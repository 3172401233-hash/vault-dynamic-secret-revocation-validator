from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .models import CheckResult, RevocationRecord, RevocationStatus, ViolationCode

if TYPE_CHECKING:
    from .engine import HardenedVaultEngine
    from .legacy import LegacyVaultEngine


def _check(
    checks: list[CheckResult],
    name: str,
    passed: bool,
    code: str,
    detail: str,
    evidence: dict[str, Any] | None = None,
) -> None:
    checks.append(
        CheckResult(
            name=name,
            passed=bool(passed),
            code=code,
            detail=detail,
            evidence=evidence or {},
        )
    )


def audit_hardened_engine(
    engine: "HardenedVaultEngine",
    *,
    recovery_ms: int | None = None,
    recovery_limit_ms: int = 3000,
    unaffected_namespace: str | None = None,
    min_unaffected_logins: int = 1,
    require_unconfirmed_reports: int = 0,
) -> list[CheckResult]:
    checks: list[CheckResult] = []

    binding_problems: list[str] = []
    binding_keys: set[tuple[str, str, str, str]] = set()
    credential_owners_by_lease: dict[str, list[str]] = {}
    credential_owners_by_account: dict[str, list[str]] = {}
    for credential in engine.credentials.values():
        lease = engine.leases.get(credential.lease_id)
        account = engine.accounts.get(credential.account_generation_id)
        if lease is None or account is None:
            binding_problems.append(f"{credential.credential_id}: missing lease or account")
            continue
        if lease.credential_id != credential.credential_id:
            binding_problems.append(f"{credential.credential_id}: lease points elsewhere")
        if credential.lease_id != lease.lease_id:
            binding_problems.append(f"{credential.credential_id}: reverse lease link mismatch")
        if lease.account_generation_id != credential.account_generation_id:
            binding_problems.append(f"{credential.credential_id}: lease account link mismatch")
        if credential.account_generation_id != account.account_generation_id:
            binding_problems.append(f"{credential.credential_id}: account link mismatch")
        if not (
            credential.namespace_id == lease.namespace_id == account.namespace_id
            and credential.role_key == lease.role_key == account.role_key
        ):
            binding_problems.append(f"{credential.credential_id}: namespace/role tuple mismatch")
        key = (
            credential.lease_id,
            credential.namespace_id,
            credential.role_key,
            credential.account_generation_id,
        )
        if key in binding_keys:
            binding_problems.append(f"duplicate unique binding {key}")
        binding_keys.add(key)
        credential_owners_by_lease.setdefault(credential.lease_id, []).append(credential.credential_id)
        credential_owners_by_account.setdefault(credential.account_generation_id, []).append(
            credential.credential_id
        )
    for lease_id, credential_ids in credential_owners_by_lease.items():
        if len(credential_ids) != 1:
            binding_problems.append(f"lease {lease_id} bound to {credential_ids}")
    for account_id, credential_ids in credential_owners_by_account.items():
        if len(credential_ids) != 1:
            binding_problems.append(f"account generation {account_id} bound to {credential_ids}")
    _check(
        checks,
        "unique_lease_namespace_role_account_binding",
        not binding_problems,
        ViolationCode.BROKEN_UNIQUE_BINDING,
        f"{len(binding_keys)} unique bindings; problems={len(binding_problems)}",
        {"problems": binding_problems[:20], "binding_count": len(binding_keys)},
    )

    namespace_problems: list[str] = []
    username_namespaces: dict[str, set[str]] = {}
    for account in engine.accounts.values():
        username_namespaces.setdefault(account.username, set()).add(account.namespace_id)
    for username, namespaces in username_namespaces.items():
        if len(namespaces) > 1:
            namespace_problems.append(f"username {username} shared by {sorted(namespaces)}")
    for namespace in engine.namespaces.values():
        try:
            backend = engine.cluster.backend_for(namespace.namespace_id, namespace.database_backend)
        except KeyError:
            namespace_problems.append(f"namespace {namespace.namespace_id} has no database backend")
            continue
        for account_id, account in backend.accounts.items():
            if account.namespace_id != namespace.namespace_id:
                namespace_problems.append(
                    f"account {account_id} belongs to {account.namespace_id} but backend is {namespace.namespace_id}"
                )
    cross_probe_failures: list[str] = []
    for credential in engine.credentials.values():
        for other_namespace in engine.namespaces:
            if other_namespace == credential.namespace_id:
                continue
            result = engine.login(
                namespace_id=other_namespace,
                username=credential.username,
                password=credential.password,
                credential_id=credential.credential_id,
            )
            if result.ok:
                cross_probe_failures.append(
                    f"{credential.credential_id} accepted in {other_namespace}"
                )
    namespace_passed = not namespace_problems and not cross_probe_failures
    _check(
        checks,
        "namespace_and_account_isolation",
        namespace_passed,
        ViolationCode.CROSS_NAMESPACE_USERNAME_REUSE,
        f"username collisions={len(namespace_problems)}; cross-namespace login successes={len(cross_probe_failures)}",
        {
            "username_collisions": namespace_problems[:20],
            "cross_login_failures": cross_probe_failures[:20],
            "namespaces": sorted(engine.namespaces),
        },
    )

    database_probe_problems: list[str] = []
    for account in engine.accounts.values():
        backend = engine.cluster.backend_for(account.namespace_id, account.backend_id)
        auth = backend.authenticate(account.namespace_id, account.username, account.password)
        expected_ok = account.state.value == "active"
        if auth.ok != expected_ok:
            database_probe_problems.append(
                f"{account.account_generation_id}: state={account.state.value} auth={auth.code} expected_ok={expected_ok}"
            )
    _check(
        checks,
        "database_account_state_matches_revocation",
        not database_probe_problems,
        ViolationCode.OLD_CREDENTIAL_LOGIN_AFTER_REVOKE,
        f"direct database probes mismatched={len(database_probe_problems)}",
        {"problems": database_probe_problems[:20]},
    )

    latest_revocations: dict[str, RevocationRecord] = {}
    for event in engine.journal.events():
        if event.event_type != "STATE_BATCH":
            continue
        for change in event.payload.get("changes", []):
            if change.get("store") == "revocations":
                latest_revocations[change["key"]] = RevocationRecord.from_dict(change["record"])

    revocation_problems: list[str] = []
    for record in engine.revocations.values():
        durable = latest_revocations.get(record.revocation_id)
        if durable is None:
            revocation_problems.append(f"{record.revocation_id}: missing from journal")
            continue
        if durable.status != record.status:
            revocation_problems.append(f"{record.revocation_id}: journal status {durable.status} != memory {record.status}")
        lease = engine.leases.get(record.lease_id)
        credential = engine.credentials.get(record.credential_id)
        account = engine.accounts.get(record.account_generation_id)
        if record.status == RevocationStatus.CONFIRMED:
            if record.confirmed_at_ms is None or record.last_ack != "DATABASE_REVOKED":
                revocation_problems.append(f"{record.revocation_id}: confirmation evidence incomplete")
            if not lease or lease.state.value != "revoked":
                revocation_problems.append(f"{record.revocation_id}: lease not revoked")
            if not credential or credential.state.value != "revoked":
                revocation_problems.append(f"{record.revocation_id}: credential not revoked")
            if not account or account.state.value != "revoked":
                revocation_problems.append(f"{record.revocation_id}: account generation not revoked")
            backend = engine.cluster.backend_for(record.namespace_id)
            db_account = backend.accounts.get(record.account_generation_id)
            if db_account is None or db_account.state.value != "revoked":
                revocation_problems.append(f"{record.revocation_id}: database still reports active state")
        elif record.status == RevocationStatus.PENDING:
            revocation_problems.append(f"{record.revocation_id}: left pending at audit")
        elif record.status == RevocationStatus.UNCONFIRMED:
            report = next(
                (item for item in engine.unconfirmed_reports if item.get("revocation_id") == record.revocation_id),
                None,
            )
            if report is None or not record.isolation_reported:
                revocation_problems.append(f"{record.revocation_id}: unconfirmed revocation not explicitly reported")
            if not lease or lease.state.value != "quarantined":
                revocation_problems.append(f"{record.revocation_id}: lease not isolated")
            if not credential or credential.state.value != "quarantined":
                revocation_problems.append(f"{record.revocation_id}: credential not isolated")
            if account is None or account.state not in ("quarantined", "unknown"):
                revocation_problems.append(f"{record.revocation_id}: account not isolated/unknown")
    _check(
        checks,
        "durable_revocation_and_isolation",
        not revocation_problems,
        ViolationCode.PENDING_REVOCATION_LOST_ON_RESTART,
        f"revocations={len(engine.revocations)} journal_records={len(latest_revocations)} problems={len(revocation_problems)}",
        {"problems": revocation_problems[:30], "unconfirmed_reports": engine.unconfirmed_reports},
    )

    policy_problems: list[str] = []
    for state in engine.policies.values():
        versions = [item.version for item in state.versions]
        if versions != sorted(versions) or len(set(versions)) != len(versions):
            policy_problems.append(f"{state.policy_key}: non-monotonic versions {versions}")
        if not state.versions or state.current_version != versions[-1]:
            policy_problems.append(f"{state.policy_key}: current version mismatch")
        for version in state.versions:
            expected_checksum = engine._policy_checksum(
                version.policy_key,
                version.path,
                version.version,
                version.allowed_operations,
                version.username_template,
                version.lease_ttl_ms,
                version.max_lease_ttl_ms,
            )
            if expected_checksum != version.checksum:
                policy_problems.append(f"{version.policy_key} v{version.version}: checksum mismatch")
            if "|" not in version.policy_key or version.namespace_id not in version.policy_key:
                policy_problems.append(f"{version.policy_key}: missing namespace-qualified key")
    for lease in engine.leases.values():
        state = engine.policies.get(lease.role_key)
        version = state.version(lease.policy_version) if state else None
        if version is None or version.checksum != lease.policy_checksum:
            policy_problems.append(f"lease {lease.lease_id}: bound policy generation missing or altered")
    _check(
        checks,
        "atomic_namespace_scoped_policy_binding",
        not policy_problems,
        ViolationCode.POLICY_PATH_BINDING_MISSING,
        f"policy paths={len(engine.policies)} problems={len(policy_problems)}",
        {"problems": policy_problems[:20]},
    )

    if recovery_ms is not None:
        recovery_passed = recovery_ms <= recovery_limit_ms
        _check(
            checks,
            "recovery_within_three_seconds",
            recovery_passed,
            ViolationCode.RECOVERY_TIMEOUT,
            f"recovery_ms={recovery_ms} limit_ms={recovery_limit_ms}",
            {"recovery_ms": recovery_ms, "limit_ms": recovery_limit_ms},
        )

    resource_problems: list[str] = []
    memory = engine.memory_usage()
    for store_name, usage in memory.items():
        if not isinstance(usage, dict) or "max_entries" not in usage:
            continue
        if usage["entries"] > usage["max_entries"]:
            resource_problems.append(f"{store_name}: entries {usage['entries']} > {usage['max_entries']}")
        if usage.get("max_bytes") is not None and usage["estimated_bytes"] > usage["max_bytes"]:
            resource_problems.append(
                f"{store_name}: bytes {usage['estimated_bytes']} > {usage['max_bytes']}"
            )
    _check(
        checks,
        "memory_caps_hard_enforced",
        not resource_problems,
        ViolationCode.MEMORY_LIMIT_NOT_ENFORCED,
        f"stores={len([u for u in memory.values() if isinstance(u,dict) and 'max_entries' in u])} problems={len(resource_problems)}",
        {"problems": resource_problems[:20], "memory": memory},
    )

    if unaffected_namespace is not None:
        unaffected_credentials = [
            credential
            for credential in engine.credentials.values()
            if credential.namespace_id == unaffected_namespace
        ]
        unaffected_successes = [
            event
            for event in engine.audit_log
            if event.event_type == "DATABASE_LOGIN_SUCCEEDED"
            and event.namespace_id == unaffected_namespace
        ]
        unaffected_revocations = [
            record
            for record in engine.revocations.values()
            if record.namespace_id == unaffected_namespace
        ]
        unaffected_problems = []
        if len(unaffected_credentials) < 1:
            unaffected_problems.append("no credentials in unaffected namespace")
        if any(credential.state.value != "active" for credential in unaffected_credentials):
            unaffected_problems.append("unaffected credential changed state")
        if len(unaffected_successes) < min_unaffected_logins:
            unaffected_problems.append(
                f"only {len(unaffected_successes)} successful logins; required {min_unaffected_logins}"
            )
        if unaffected_revocations:
            unaffected_problems.append("unexpected revocation records")
        _check(
            checks,
            "unaffected_namespace_authorization",
            not unaffected_problems,
            ViolationCode.UNAFFECTED_NAMESPACE_FAILURE,
            f"credentials={len(unaffected_credentials)} successful_logins={len(unaffected_successes)}",
            {
                "problems": unaffected_problems,
                "successful_login_sequences": [event.sequence for event in unaffected_successes[-10:]],
            },
        )

    if require_unconfirmed_reports > 0:
        report_count = len(engine.unconfirmed_reports)
        _check(
            checks,
            "unconfirmed_revocations_explicitly_reported",
            report_count >= require_unconfirmed_reports,
            ViolationCode.UNCONFIRMED_REVOCATION_NOT_ISOLATED,
            f"reports={report_count} required={require_unconfirmed_reports}",
            {"reports": engine.unconfirmed_reports},
        )

    return checks


def detect_legacy_violations(
    legacy: "LegacyVaultEngine",
    observations: dict[str, Any],
) -> list[str]:
    codes: set[str] = set()

    collisions: list[str] = []
    for username, account in legacy.database.accounts.items():
        if len(account["namespaces"]) > 1 or account["collision_count"] > 0:
            collisions.append(username)
    if collisions:
        codes.add(ViolationCode.CROSS_NAMESPACE_USERNAME_REUSE)

    if any(ack["success"] and not ack["db_confirmed"] for ack in legacy.revocation_acks):
        codes.add(ViolationCode.REVOCATION_ACK_WITHOUT_CONFIRMATION)

    for probe in observations.get("login_probes", []):
        if probe.get("ok"):
            phase = probe.get("phase")
            if phase == "after_revoke":
                codes.add(ViolationCode.OLD_CREDENTIAL_LOGIN_AFTER_REVOKE)
            elif phase == "after_restart":
                codes.add(ViolationCode.OLD_CREDENTIAL_REUSED_AFTER_RESTART)

    restart = observations.get("restart", {})
    if restart.get("pending_before", 0) > 0 and restart.get("pending_after", 0) == 0:
        target_revoked = any(
            call.get("username") == observations.get("revoked_username")
            for call in legacy.database.revoke_calls
        )
        if not target_revoked:
            codes.add(ViolationCode.PENDING_REVOCATION_LOST_ON_RESTART)

    for renewal in observations.get("renew_probes", []):
        if renewal.get("ok") and renewal.get("phase") in {"after_revoke", "after_restart"}:
            codes.add(ViolationCode.STALE_LEASE_RENEWED)

    if legacy.leases and all(lease.get("policy_version") is None for lease in legacy.leases.values()):
        codes.add(ViolationCode.POLICY_PATH_BINDING_MISSING)

    if len(legacy.policies) and all(
        policy.get("published_for_namespace") for policy in legacy.policies.values()
    ) and len({policy["role_name"] for policy in legacy.policies.values()}) == len(legacy.policies):
        if any(
            len(account["namespaces"]) > 1
            for account in legacy.database.accounts.values()
        ):
            codes.add(ViolationCode.POLICY_CROSS_NAMESPACE_LEAK)

    limits = legacy.resource_limits()
    if all(item.get("max_entries") is None for item in limits.values()):
        codes.add(ViolationCode.MEMORY_LIMIT_NOT_ENFORCED)

    return sorted(codes)
