# Vault 动态凭据撤销验证器

本仓库是一个纯 Python 标准库、确定性、可离线运行的 Vault 数据库动态凭据撤销
参考实现与独立验收器。它在进程内建模 namespace、数据库角色/路径策略、lease、
动态凭据、数据库账号代次、待撤销记录、WAL/JSONL 日志、数据库后端故障、重启、
客户端重试和混沌交错，不连接真实 Vault、数据库或网络。

验证目标是题面中的复合事故：lease 续期、路径策略轮换、存储后端故障和客户端
重试交错；旧状态恢复后继续操作；不同 namespace 取得相同用户名；撤销返回成功
但数据库账号仍可登录；后端重启丢失 pending revocation；旧凭据被新 workload
复用。仓库同时提供故意缺少围栏和持久化的朴素对照引擎，稳定复现这些违规。

## 一分钟运行

```bash
# 编译、24 个 unittest、完整验收（canonical + 24 个交错种子 + 负面对照 +
# 资源上限 + 文件 journal 重启 + 确定性 SLO 门禁），并写出 artifacts 报告
./run_checks.sh

# 只运行测试
python3 -m unittest discover -s tests -p 'test_*.py' -v

# 完整验收
python3 validate.py
python3 -m vault_dynamic_secret_validator acceptance

# 快速验收（4 个矩阵种子）
python3 validate.py --quick
python3 -m vault_dynamic_secret_validator acceptance --quick

# 可选：在验收报告中加入共享主机墙钟微基准（不作为严格门禁）
python3 -m vault_dynamic_secret_validator acceptance --quick --with-wall-benchmark

# canonical 事故的人类可读/JSON 输出
python3 -m vault_dynamic_secret_validator demo
python3 -m vault_dynamic_secret_validator demo --json

# 混沌矩阵与性能基准
python3 -m vault_dynamic_secret_validator chaos --cases 24
python3 -m vault_dynamic_secret_validator benchmark
```

当前环境（Python 3.14、仅标准库）最近一次完整 `./run_checks.sh` 中：

- `24` 个 unittest 全部 `OK`。
- canonical 战役与 `24` 个交错矩阵种子全部 `PASS`。
- 确定性 SLO 模型吞吐保持率 `0.923423 >= 0.75`，P99 开销比
  `1.081445 <= 1.15`。
- `benchmark` 命令提供带 10 ms 模拟 I/O floor 的墙钟配对微基准；批量任务
  共享主机时 P99 可能受调度噪声影响，因此 `run_checks.sh` 的严格门禁使用
  确定性成本模型，墙钟数据按需运行并作为环境证据。
- 朴素引擎完整复现 `9` 类题面违规码。
- 文件 JSONL journal 重启后，pending revocation 被恢复并最终确认，已确认
  撤销在重启后仍使旧凭据和数据库账号被拒绝。
- 四类核心内存账本均有条目数和近似字节上限，超限以 `CapacityExceeded`
  fail-closed。

## 强制安全不变量

- 每个动态凭据唯一绑定一个 `lease_id`、一个 `namespace_id`、一个
  `role_key` 和一个 `account_generation_id`；反向链接和四元组均唯一。
- 用户名和账号 UID 带 namespace/role/sequence 限定；每个 namespace 使用独立
  模拟数据库后端，跨 namespace 登录探针必须失败。
- 撤销先持久化 `PENDING` intent 和 fence token，再调用幂等数据库撤销；只有
  数据库确认且 `CONFIRMED` 快照写入日志后，`revoke_lease` 才返回
  `confirmed=true`。
- 撤销结果未知时立即把 lease/credential/account 置为 `QUARANTINED` 并尝试
  隔离数据库账号；无法在 3000 ms 截止前确认时记录 `UNCONFIRMED` 和显式报告。
- 重启通过事件日志重放恢复全部状态；pending revocation 立即进入对账，
  confirmed revocation 保持终态。
- 撤销完成后，旧凭据不能读取、续期、通过 Vault 登录门禁，也不能通过模拟
  数据库认证。
- 路径策略使用单调版本和 checksum；签发时绑定不可变 `policy_version`，
  轮换只影响新签发，不跨 namespace 泄漏。
- lease、凭据、撤销记录、策略状态分别由 `BoundedMap` 限制条目数和估算字节；
  审计日志使用有界 ring buffer。
- 未受影响 namespace 持续签发、登录和续期，不参与故障撤销。

## 题面风险到实现的映射

| 题面风险 | 硬化协议机制 | 关键拒绝/发现码 |
| --- | --- | --- |
| 旧 lease/状态恢复后继续续期或使用 | 终态状态机、唯一绑定校验、重启重放和对账；撤销后所有入口检查同一绑定 | `CREDENTIAL_REVOKED`、`CREDENTIAL_QUARANTINED`、`LEASE_FENCED` |
| 另一 namespace 取得同用户名 | namespace 限定用户名/账号 ID、独立 DB backend、跨 namespace 探针 | `CROSS_NAMESPACE_USERNAME_REUSE`、`NAMESPACE_BINDING_MISMATCH` |
| 撤销已返回成功但数据库仍可登录 | 不允许在数据库确认前返回成功；两阶段持久化确认；独立直连数据库审计 | `REVOCATION_ACK_WITHOUT_CONFIRMATION`、`OLD_CREDENTIAL_LOGIN_AFTER_REVOKE` |
| 后端重启丢失 pending revocation | `STATE_BATCH` 事件日志、内存/文件 journal、重启重放、pending 立即重试 | `PENDING_REVOCATION_LOST_ON_RESTART`、`DURABLE_CONFIRMED_REVOCATION_LOST` |
| 旧凭据被新 workload 复用 | 撤销终态同时阻断 Vault 门禁和数据库认证；重启后再次探针 | `OLD_CREDENTIAL_REUSED_AFTER_RESTART`、`ACCOUNT_REVOKED` |
| 路径策略轮换与续期/重试交错 | 单调 policy generation、checksum、lease 绑定版本、幂等续期请求 | `POLICY_PATH_BINDING_MISSING`、`PATH_POLICY_FENCED` |
| 存储故障和客户端重试重复创建 | 请求级幂等键、确定性资源 ID、journal commit 失败不更新内存、同请求重放 | `IDEMPOTENT_RETRY`、`STORAGE_BACKEND_UNAVAILABLE` |
| 无法确认撤销的连接 | 立即 quarantine/isolate、截止时间、critical report、独立审计 | `UNCONFIRMED_REVOCATION_ISOLATED`、`ACCOUNT_QUARANTINED` |
| 恢复超过 3 秒 | 虚拟时钟截止时间、指数退避对账、矩阵记录最大恢复时间 | `RECOVERY_TIMEOUT` |
| 吞吐/P99 退化 | 确定性成本模型门禁和墙钟配对微基准 | `throughput_gate_passed`、`p99_gate_passed` |
| 内存无真实上限 | 四个核心 `BoundedMap` 的 entries/bytes 双上限和拒绝计数 | `MEMORY_LIMIT_NOT_ENFORCED`、`CapacityExceeded` |
| 故障影响未受影响 namespace | 独立 namespace/backend/policy 和持续业务探针 | `UNAFFECTED_NAMESPACE_FAILURE` |

朴素对照引擎 `LegacyVaultEngine` 使用全局角色序号生成不带 namespace 的用户名、
只把撤销队列放在进程内存、先返回成功且不等待数据库确认、重启清空队列、不绑定
policy/account generation，因此会被独立审计器检出上述事故码。

## 目录结构

| 路径 | 职责 |
| --- | --- |
| `vault_dynamic_secret_validator/models.py` | 枚举、Namespace、PolicyVersion/State、Lease、Credential、AccountGeneration、RevocationRecord、报告模型 |
| `vault_dynamic_secret_validator/bounded.py` | `ResourceLimits`、`BoundedMap`、`BoundedEventLog`、近似字节计量和容量异常 |
| `vault_dynamic_secret_validator/errors.py` | 协议、存储、数据库撤销异常和稳定错误码 |
| `vault_dynamic_secret_validator/journal.py` | `MemoryJournal` 与逐行 flush/fsync 的 `FileJournal`、故障注入 |
| `vault_dynamic_secret_validator/database.py` | namespace 隔离的模拟数据库、账号状态、撤销/隔离/认证故障；朴素共享数据库 |
| `vault_dynamic_secret_validator/engine.py` | `HardenedVaultEngine`：签发、幂等重试、续期、读取、登录、撤销、隔离、对账、重启恢复和资源账 |
| `vault_dynamic_secret_validator/legacy.py` | 故意不安全的朴素对照引擎 |
| `vault_dynamic_secret_validator/auditor.py` | 独立不变量审计和朴素事故码检测 |
| `vault_dynamic_secret_validator/scenario.py` | canonical 事故、8 类故障家族、24 种子矩阵、资源上限和文件 journal 战役 |
| `vault_dynamic_secret_validator/performance.py` | 百分位、确定性 SLO 成本模型和带 I/O floor 的墙钟基准 |
| `vault_dynamic_secret_validator/acceptance.py` | 门禁聚合、JSON/JSONL 报告和 CLI |
| `tests/` | 24 个 `unittest`：资源、绑定/策略、撤销恢复、战役/负面对照、SLO/CLI |
| `docs/DESIGN.md` | 中文设计文档：根因、时序、状态机、恢复算法、SLO 和边界 |
| `artifacts/` | 验收报告、`result.json` 和战役轨迹 |

## API 示例

```python
from vault_dynamic_secret_validator import HardenedVaultEngine, ResourceLimits

engine = HardenedVaultEngine(limits=ResourceLimits())
engine.register_namespace("ns-payments", "Payments")
engine.publish_policy("ns-payments", "app")

issued = engine.issue(
    namespace_id="ns-payments",
    role_name="app",
    request_id="workload-request-001",
)

login = engine.login(
    namespace_id="ns-payments",
    username=issued.credential.username,
    password=issued.credential.password,
)
assert login.ok

outcome = engine.revoke_lease(issued.lease.lease_id)
if not outcome.confirmed:
    engine.reconcile()

engine.recover()
```

## 报告产物

- `artifacts/vault-dynamic-secret-revocation-report.json`：完整门禁、canonical
  检查、矩阵结果、朴素对照、资源用量、文件重启和性能数据。
- `artifacts/result.json`：精简机器可读门禁和总体 `passed`。
- `artifacts/campaign-trace.jsonl`：所有战役的确定性事件轨迹。

本验证器中的时间、故障和性能成本均为离线确定性模型；它用于证明协议不变量和
验收门禁，不替代真实 Vault/数据库的故障注入、压测或生产审计。
