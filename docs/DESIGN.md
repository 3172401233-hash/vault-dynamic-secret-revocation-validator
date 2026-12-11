# Vault 动态凭据撤销验证器设计

## 1. 问题模型

系统模拟 Vault Database Secrets Engine 的动态凭据生命周期。一次签发涉及四个
必须可追溯的身份维度：

- `namespace_id`：租户/命名空间边界。
- `role_key = namespace_id|mount_path|role_name`：数据库角色和路径策略。
- `lease_id`：动态凭据租约。
- `account_generation_id`：数据库账号代次。

事故不是单一接口错误，而是多个异步边界交错：

1. lease 续期与路径策略版本轮换并发。
2. 存储后端提交失败或重启，客户端使用相同 request id 重试。
3. 旧进程/旧状态恢复后处理迟到操作。
4. namespace 间用户名分配没有限定，导致同用户名和共享账号。
5. 撤销接口在数据库确认前返回成功，或把超时当成成功。
6. pending revocation 只存在于进程内存，后端重启后丢失。
7. 旧凭据字符串仍被新 workload 复用，而数据库账号未被真正撤销。

因此修复不能只在某个 `revoke` 函数中加判断，而要建立“持久意图—外部确认—
终态围栏—恢复对账—独立审计”的闭环。

## 2. 设计原则

- **Fail closed**：无法确认撤销时，凭据和账号进入隔离状态；容量不足时拒绝写入。
- **持久化先于成功**：撤销意图和每个关键状态快照先进入 append-only journal，
  再更新内存视图和返回结果。
- **身份绑定不可变**：签发后 lease/credential 固定绑定 namespace、role、
  policy version、account generation；策略轮换不改写历史绑定。
- **幂等**：签发和撤销使用稳定键；重试返回同一资源或同一撤销结果。
- **命名空间强隔离**：用户名、账号 UID、数据库 backend 和策略 key 均包含
  namespace；跨 namespace 请求在绑定校验处失败。
- **恢复可重放**：所有权威状态变化都序列化为 `STATE_BATCH` 事件；重启后从
  journal 重建内存 BoundedMap。
- **显式不确定状态**：数据库超时/不可用不等于撤销成功，也不等于安全；系统
  进入 `PENDING + QUARANTINED`，超过 SLO 后进入 `UNCONFIRMED` 并报告。
- **资源有界**：核心状态使用带条目数和估算字节数的 `BoundedMap`，默认
  上限可在 `ResourceLimits` 中调整。
- **确定性验收**：虚拟时钟、种子随机和固定故障序列保证战役可重复；性能
  门禁使用确定性成本模型，墙钟基准只作为环境证据。

## 3. 核心实体和绑定

`Namespace` 关联独立的 `DatabaseBackend`。`PathPolicyState` 保存同一
`policy_key` 的单调 `PathPolicyVersion` 列表，每个版本包含：

- `version` 和 SHA-256 `checksum`；
- 允许操作 `issue/renew/revoke/login`；
- 用户名模板、TTL 和最大 TTL；
- `ACTIVE/SUPERSEDED/FENCED` 状态。

签发时生成：

```text
username              = vault_<namespace_slug>_<role_slug>_<sequence:06d>
account_generation_id= acctgen_<namespace_slug>_<role_slug>_<sequence:06d>
credential_id         = cred_<namespace_slug>_<role_slug>_<sequence:06d>
lease_id              = lease_<namespace_slug>_<role_slug>_<sequence:06d>
```

sequence 由已提交 credential 计数推导；journal 重放后保持单调。即使客户端
重试触发 journal 提交失败，也不会产生第二个已提交 credential；相同 request
id 的成功重试直接从 idempotency 记录重建同一结果。

审计器独立验证：

- 每个 credential 的正向和反向链接一致；
- 四元组 `(lease_id, namespace_id, role_key, account_generation_id)` 唯一；
- 每个 lease 和 account generation 只绑定一个 credential；
- 没有跨 namespace 用户名碰撞；
- 每个 namespace 的数据库 backend 中账号归属正确；
- 对每个 credential 用其他 namespace 发起登录必须失败。

## 4. 撤销状态机

撤销记录状态：

```text
PENDING -> CONFIRMED
PENDING -> UNCONFIRMED（超过 3000 ms 仍无法确认）
```

凭据/lease 状态：

```text
ACTIVE -> REVOKING -> REVOKED
ACTIVE -> REVOKING -> QUARANTINED -> REVOKED
ACTIVE -> QUARANTINED -> UNCONFIRMED_REPORT
```

数据库账号状态：

```text
ACTIVE -> REVOKE_PENDING -> REVOKED
ACTIVE -> REVOKE_PENDING -> QUARANTINED -> REVOKED
ACTIVE -> REVOKE_PENDING -> UNKNOWN（隔离也失败）
```

### 4.1 正常撤销时序

1. `revoke_lease(lease_id)` 加载 lease、credential、account。
2. 若已有 `CONFIRMED` 记录，幂等返回成功；若已有 `PENDING`，继续对账。
3. 创建 `RevocationRecord`，设置 `deadline_at_ms = now + 3000` 和
   `fence_token`。
4. 将 lease/credential 置 `REVOKING`、account 置 `REVOKE_PENDING`。
5. 一个 `STATE_BATCH` journal 事件原子提交撤销记录和三个状态快照。
6. 调用 namespace 对应数据库 backend 的幂等 `revoke_account(operation_id=revocation_id)`。
7. 数据库返回成功后，将撤销记录置 `CONFIRMED`，所有实体置 `REVOKED`，
   再次持久化终态。
8. 只有第 7 步提交完成后，调用方才得到 `confirmed=true`。

真实 Vault 实现中，第 5 步对应持久化撤销意图/队列，第 6 步对应数据库
`DROP USER`、`REVOKE` 或角色撤销；第 7 步对应确认回执和本地终态提交。

### 4.2 超时、错误和不可用

数据库调用抛出 uncertain/error/unavailable 时：

1. 记录 attempts、错误码和下一次退避时间：`100/200/400/800 ms` 封顶。
2. 立即调用 `isolate_account`（例如禁用账号、轮换密码或阻断登录）。
3. 隔离成功：account 为 `QUARANTINED`，所有 Vault 登录和续期被拒绝。
4. 隔离失败：account 为 `UNKNOWN`，但 Vault 绑定门禁仍拒绝访问，并在报告
   中标记 `isolation_confirmed=false`。
5. 到达 deadline 仍未确认：撤销记录置 `UNCONFIRMED`，生成 critical report，
   审计事件 `UNCONFIRMED_REVOCATION_REPORTED`。

因此“无法确认”不会被伪装成撤销成功；连接在控制面和可用数据库隔离路径上
保持拒绝，且运维/验收器能看到明确记录。

### 4.3 重启恢复

`recover(now_ms)` 的算法：

1. 记录当前 journal 事件数。
2. 清空内存 BoundedMap 和临时审计 ring。
3. 顺序重放所有 `STATE_BATCH`，通过 `from_dict` 重建实体。
4. 重新注册 journal 中出现的 namespace 到 `DatabaseCluster`。
5. 对所有 `PENDING` revocation 将 `next_retry_at_ms` 设为恢复时间，使
   对账立即有机会执行。
6. 重建 `unconfirmed_reports`。
7. 追加 `BACKEND_RESTART_RECOVERED` 事件并返回恢复报告。

`FileJournal` 每行一个 JSON 事件，写入后 `flush` + `os.fsync`；重新打开
文件即可模拟真实进程重启。验收中的文件 journal 战役证明：重启前的 pending
记录恢复后可确认，重启前已 confirmed 的记录仍为终态且数据库登录被拒绝。

## 5. 策略轮换和重试交错

策略发布创建新版本而不是原地覆盖。新版本有 checksum，旧版本保留在有界历史
中并标记 `SUPERSEDED`；若显式 `fence_previous=True`，旧版本标记
`FENCED`，绑定该版本的续期会被拒绝。

已有 lease 保留签发时的 `policy_version` 和 checksum。普通轮换不破坏未撤销
lease 的续期，但续期使用当前策略 TTL 并受 `max_lease_ttl_ms` 限制；若
策略生成被围栏，则拒绝。新签发必须使用 `current` 版本。

客户端重试分为两类：

- 同一 `request_id` 的签发重试：idempotency record 保存资源 ID，重放返回
  同一 credential/lease/account。
- 同一 renewal request id：在 lease 仍 active 时返回原续期结果；若期间
  撤销已发生，状态检查优先，返回 `CREDENTIAL_REVOKED/QUARANTINED`。

存储 journal 注入 `fail_next_commits` 时，提交失败发生在内存更新之前，因此
调用方收到 `STORAGE_BACKEND_UNAVAILABLE`，重试不会依赖未提交状态。

## 6. 命名空间隔离

每个 namespace 有独立 `DatabaseBackend`，其账号索引为
`(namespace_id, username) -> account_generation_id`。全局账号 ID 和用户名
包含 namespace slug，避免不同数据库实例或共享模拟库中的同名冲突。

`HardenedVaultEngine.login` 的查找首先限定调用传入的 `namespace_id`；即使
客户端出示其他 namespace 的 credential id，也会因 namespace 不匹配返回
`CREDENTIAL_NOT_FOUND`。审计器还会自动对每个凭据执行跨 namespace 登录探针。

未受影响的 `ns-billing`/`ns-safe` 拥有独立角色策略和持续成功登录；战役检查
要求其凭据保持 active、存在足够成功登录审计、没有撤销记录。

## 7. 内存上限

`BoundedMap` 同时维护：

- `max_entries`；
- `max_bytes`（通过递归 `estimate_size` 估算字符串、容器和 dataclass）；
- 当前字节数、峰值条目/字节、拒绝次数。

写入新键前执行 `check_put`；超限抛 `CapacityExceeded`，且不会先改 journal。
四个题面点名的账本分别是：

| 账本 | store name | 默认上限 |
| --- | --- | --- |
| lease | `secret-leases` | 4096 entries，64 MiB estimated bytes |
| 凭据 | `dynamic-credentials` | 4096 entries，64 MiB |
| 待撤销/撤销记录 | `revocation-records` | 2048 entries，64 MiB |
| 策略状态 | `path-policy-state` | 256 policy paths，每路径最多 16 versions，64 MiB |

另有 namespace、account generation、idempotency 和 audit ring 上限。资源
验收使用极小 limits 实际触发 namespace、policy、credential、revocation 和
byte cap。

## 8. SLO 和性能

恢复时间使用确定性虚拟时钟测量。canonical 战役从首次撤销不确定到确认约
`50 ms`；可恢复矩阵种子通常为 `150–370 ms`；两个永久不可确认故障家族在
`3000 ms` deadline 完成显式 `UNCONFIRMED` 裁决，同时隔离在首次失败时生效。

性能门禁使用固定种子成本模型：

- baseline 每次签发约 `1000 + 0..139 us`；
- hardened 增加 journal、绑定检查、有界账本和审计成本；
- 2000 次样本计算吞吐比和最近秩 P99。

参考结果：吞吐比约 `0.923`，P99 比约 `1.081`，满足 `>=0.75` 和
`<=1.15`。`performance.wall_issue_benchmark` 还用
`time.perf_counter_ns` 配对测量真实热路径，并在计时区域加入 10 ms 模拟
数据库/存储 I/O floor，避免纯 Python 数据结构差异掩盖真实 I/O 主导的协议
开销。由于批量任务共享主机时单个调度停顿会显著影响小样本 P99，默认验收不
运行墙钟基准；需要环境证据时使用 `benchmark` 或
`acceptance --with-wall-benchmark`。`result.json` 的总体安全/SLO 门禁以
确定性模型和功能检查为准，墙钟结果仅作为可选证据。

## 9. 战役和独立审计

`run_canonical_campaign` 固定复现完整叙事：

payments 签发、analytics 同名角色签发、billing 正常业务；续期、策略 v2
轮换、存储提交失败重试；payments 撤销首次超时并隔离；后端重启；journal
重放；清故障后对账确认；撤销后读取/续期/登录/新 workload 复用全部拒绝；
二次重启后仍拒绝；analytics/billing 保持正常。

`run_matrix_case(seed)` 用 `seed % 8` 覆盖八个故障家族：

0. 撤销超时后恢复；
1. 撤销错误后恢复；
2. 超时 + 重启前未确认；
3. 确认后重启；
4. 存储提交失败和幂等重试；
5. 策略轮换期间续期；
6. 永久不确定但隔离成功，3 秒截止报告；
7. 数据库不可达且隔离/认证路径不可用，显式报告。

独立 `audit_hardened_engine` 不读取战役自报结论，而是重新检查对象链接、
journal 最新快照、数据库 backend 状态、直接认证、策略 checksum、资源用量、
恢复时间和未受影响 namespace。`detect_legacy_violations` 则把朴素引擎的
观测映射到 9 个稳定违规码。

## 10. 验证入口和产物

- `./run_checks.sh`：编译、`unittest discover`、完整 acceptance。
- `python3 -m unittest discover -s tests`：24 个测试。
- `python3 validate.py`：完整验收并写 `artifacts/`。
- `python3 -m vault_dynamic_secret_validator acceptance --quick`：快速门禁。

报告中的 `gates.overall_passed` 只有在战役、矩阵、绑定、namespace、撤销
持久化、策略、未受影响 namespace、文件 journal、资源上限、朴素对照复现、
恢复 SLO 和确定性性能模型全部通过时才为 true。

## 11. 边界和生产映射

本项目是协议验证器而非 Vault 插件。它用进程内状态和虚拟时间证明安全语义，
不模拟真实网络包、Raft 共识、Vault token/ACL、数据库驱动方言或磁盘 fsync
延迟。生产落地时应将本文的状态机映射到：

- Vault storage 中的 durable revocation queue / WAL；
- 数据库 secret engine 的幂等撤销 API 和外部数据库确认；
- Vault lease expiration/revocation 与重试语义；
- namespace 隔离的存储前缀和数据库连接；
- 策略版本与角色配置的原子发布；
- 真实故障注入、线程/进程并发测试和压测；
- 指标、告警和 `UNCONFIRMED` revocation 的人工处置流程。
