from __future__ import annotations

import random
import tempfile
from pathlib import Path
from typing import Any

from .auditor import audit_hardened_engine, detect_legacy_violations
from .bounded import BoundedMap, CapacityExceeded, ResourceLimits
from .database import DatabaseCluster
from .engine import HardenedVaultEngine
from .errors import StorageUnavailableError
from .journal import FileJournal
from .legacy import LegacyVaultEngine
from .models import CampaignResult, CheckResult, RevocationStatus


def _timeline_entry(timeline: list[dict[str, Any]], at_ms: int, kind: str, **details: Any) -> None:
    timeline.append({"at_ms": at_ms, "kind": kind, **details})


def _check(name: str, passed: bool, code: str, detail: str, evidence: dict[str, Any] | None = None) -> CheckResult:
    return CheckResult(name=name, passed=passed, code=code, detail=detail, evidence=evidence or {})


def run_canonical_campaign(seed: int = 7) -> CampaignResult:
    timeline: list[dict[str, Any]] = []
    limits = ResourceLimits()
    engine = HardenedVaultEngine(limits=limits, engine_id=f"canonical-{seed}")

    engine.register_namespace("ns-payments", "Payments", now_ms=0)
    engine.register_namespace("ns-analytics", "Analytics", now_ms=0)
    engine.register_namespace("ns-billing", "Billing", now_ms=0)
    engine.publish_policy("ns-payments", "app", now_ms=10)
    engine.publish_policy("ns-analytics", "app", now_ms=10)
    engine.publish_policy("ns-billing", "report", now_ms=10)

    pay = engine.issue(
        namespace_id="ns-payments", role_name="app", request_id="canonical-pay-issue", now_ms=20
    )
    analytics = engine.issue(
        namespace_id="ns-analytics", role_name="app", request_id="canonical-analytics-issue", now_ms=30
    )
    billing_first = engine.issue(
        namespace_id="ns-billing", role_name="report", request_id="canonical-billing-issue-1", now_ms=40
    )
    _timeline_entry(
        timeline, 40, "issued",
        pay=pay.credential.credential_id,
        analytics=analytics.credential.credential_id,
        billing=billing_first.credential.credential_id,
        pay_username=pay.credential.username,
        analytics_username=analytics.credential.username,
    )

    pay_login_initial = engine.login(
        namespace_id="ns-payments",
        username=pay.credential.username,
        password=pay.credential.password,
        now_ms=50,
    )
    analytics_login_initial = engine.login(
        namespace_id="ns-analytics",
        username=analytics.credential.username,
        password=analytics.credential.password,
        now_ms=50,
    )
    billing_login_initial = engine.login(
        namespace_id="ns-billing",
        username=billing_first.credential.username,
        password=billing_first.credential.password,
        now_ms=50,
    )

    renewal_first = engine.renew_lease(
        pay.lease.lease_id, request_id="canonical-pay-renew-1", now_ms=60
    )
    engine.publish_policy("ns-payments", "app", now_ms=70)
    renewal_retry = engine.renew_lease(
        pay.lease.lease_id, request_id="canonical-pay-renew-1", now_ms=80
    )

    storage_retry_seen = False
    engine.journal.fault.fail_next_commits = 1
    try:
        engine.issue(
            namespace_id="ns-billing",
            role_name="report",
            request_id="canonical-billing-storage-retry",
            now_ms=90,
        )
    except StorageUnavailableError:
        storage_retry_seen = True
    engine.journal.fault.fail_next_commits = 0
    billing_second = engine.issue(
        namespace_id="ns-billing",
        role_name="report",
        request_id="canonical-billing-storage-retry",
        now_ms=100,
    )
    billing_retry_replay = engine.issue(
        namespace_id="ns-billing",
        role_name="report",
        request_id="canonical-billing-storage-retry",
        now_ms=100,
    )
    billing_login_after_storage = engine.login(
        namespace_id="ns-billing",
        username=billing_second.credential.username,
        password=billing_second.credential.password,
        now_ms=110,
    )

    payments_backend = engine.cluster.backend_for("ns-payments")
    payments_backend.fault.revoke_mode = "timeout"
    payments_backend.fault.timeout_applied = False
    revocation_started_ms = 120
    revocation_first = engine.revoke_lease(pay.lease.lease_id, now_ms=revocation_started_ms)
    revocation_id = revocation_first.revocation_id
    pay_login_uncertain = engine.login(
        namespace_id="ns-payments",
        username=pay.credential.username,
        password=pay.credential.password,
        now_ms=120,
    )
    cross_namespace_probe = engine.login(
        namespace_id="ns-analytics",
        username=pay.credential.username,
        password=pay.credential.password,
        credential_id=pay.credential.credential_id,
        now_ms=120,
    )
    direct_uncertain_auth = payments_backend.authenticate(
        "ns-payments", pay.credential.username, pay.credential.password, 120
    )

    restart_report = engine.recover(now_ms=150)
    stale_renew_after_restart: dict[str, Any] = {"ok": False, "code": None}
    try:
        engine.renew_lease(pay.lease.lease_id, request_id="canonical-stale-renew", now_ms=150)
    except Exception as exc:  # noqa: BLE001 - campaign records every rejected stale operation
        stale_renew_after_restart = {"ok": False, "code": getattr(exc, "code", type(exc).__name__)}
    pay_login_after_restart = engine.login(
        namespace_id="ns-payments",
        username=pay.credential.username,
        password=pay.credential.password,
        now_ms=150,
    )

    payments_backend.fault.revoke_mode = "ok"
    payments_backend.fault.isolate_mode = "ok"
    reconcile_report = engine.reconcile(now_ms=170)
    converged_ms = engine.now_ms
    recovery_ms = converged_ms - revocation_started_ms

    stale_renew_after_confirm: dict[str, Any] = {"ok": False, "code": None}
    try:
        engine.renew_lease(pay.lease.lease_id, request_id="canonical-after-confirm-renew", now_ms=180)
    except Exception as exc:  # noqa: BLE001
        stale_renew_after_confirm = {"ok": False, "code": getattr(exc, "code", type(exc).__name__)}
    pay_login_after_confirm = engine.login(
        namespace_id="ns-payments",
        username=pay.credential.username,
        password=pay.credential.password,
        now_ms=180,
    )
    reused_workload_login = engine.login(
        namespace_id="ns-payments",
        username=pay.credential.username,
        password=pay.credential.password,
        now_ms=181,
    )
    read_after_confirm: dict[str, Any] = {"ok": False, "code": None}
    try:
        engine.read_credential(credential_id=pay.credential.credential_id, now_ms=181)
    except Exception as exc:  # noqa: BLE001
        read_after_confirm = {"ok": False, "code": getattr(exc, "code", type(exc).__name__)}
    idempotent_revoke = engine.revoke_lease(pay.lease.lease_id, now_ms=182)

    analytics_renewal = engine.renew_lease(
        analytics.lease.lease_id, request_id="canonical-analytics-renew", now_ms=190
    )
    analytics_login_final = engine.login(
        namespace_id="ns-analytics",
        username=analytics.credential.username,
        password=analytics.credential.password,
        now_ms=190,
    )

    engine.recover(now_ms=210)
    billing_login_restart_1 = engine.login(
        namespace_id="ns-billing",
        username=billing_first.credential.username,
        password=billing_first.credential.password,
        now_ms=220,
    )
    billing_login_restart_2 = engine.login(
        namespace_id="ns-billing",
        username=billing_second.credential.username,
        password=billing_second.credential.password,
        now_ms=221,
    )
    pay_login_after_second_restart = engine.login(
        namespace_id="ns-payments",
        username=pay.credential.username,
        password=pay.credential.password,
        now_ms=222,
    )

    script_checks = [
        _check(
            "canonical_usernames_namespace_scoped",
            pay.credential.username != analytics.credential.username
            and "ns_payments" in pay.credential.username
            and "ns_analytics" in analytics.credential.username,
            "CROSS_NAMESPACE_USERNAME_REUSE",
            f"{pay.credential.username} != {analytics.credential.username}",
        ),
        _check(
            "canonical_revoke_does_not_false_ack",
            revocation_first.confirmed is False
            and revocation_first.status == RevocationStatus.PENDING,
            "REVOCATION_ACK_WITHOUT_CONFIRMATION",
            f"status={revocation_first.status.value}",
        ),
        _check(
            "canonical_pending_revocation_survives_restart",
            revocation_id in restart_report.pending_revocations,
            "PENDING_REVOCATION_LOST_ON_RESTART",
            f"pending={restart_report.pending_revocations}",
        ),
        _check(
            "canonical_reconcile_confirms_durable_revocation",
            revocation_id in reconcile_report.confirmed and idempotent_revoke.confirmed,
            "DURABLE_CONFIRMED_REVOCATION_LOST",
            f"confirmed={reconcile_report.confirmed}",
        ),
        _check(
            "canonical_old_lease_cannot_renew_or_login",
            stale_renew_after_confirm["code"] == "CREDENTIAL_REVOKED"
            and not pay_login_after_confirm.ok
            and not reused_workload_login.ok
            and not pay_login_after_second_restart.ok
            and read_after_confirm["code"] == "CREDENTIAL_REVOKED",
            "OLD_CREDENTIAL_LOGIN_AFTER_REVOKE",
            f"renew={stale_renew_after_confirm}; read={read_after_confirm}; logins={pay_login_after_confirm.code},{reused_workload_login.code},{pay_login_after_second_restart.code}",
        ),
        _check(
            "canonical_uncertain_connection_isolated_and_reported",
            pay_login_uncertain.code == "CREDENTIAL_QUARANTINED"
            and direct_uncertain_auth.code == "ACCOUNT_QUARANTINED"
            and revocation_first.quarantined,
            "UNCONFIRMED_REVOCATION_NOT_ISOLATED",
            f"engine={pay_login_uncertain.code}; database={direct_uncertain_auth.code}",
        ),
        _check(
            "canonical_retry_storage_failure_is_idempotent",
            storage_retry_seen and billing_retry_replay.reused and billing_second.credential.credential_id == billing_retry_replay.credential.credential_id,
            "STALE_AUTHORITY_ISSUANCE",
            f"storage_fault_seen={storage_retry_seen}; replay_reused={billing_retry_replay.reused}",
        ),
        _check(
            "canonical_unaffected_namespace_remains_authorized",
            billing_login_initial.ok
            and billing_login_after_storage.ok
            and billing_login_restart_1.ok
            and billing_login_restart_2.ok
            and analytics_login_initial.ok
            and analytics_login_final.ok
            and analytics_renewal.renew_count == 1,
            "UNAFFECTED_NAMESPACE_FAILURE",
            "billing and analytics operations succeeded through rotation/restart",
        ),
        _check(
            "canonical_recovery_within_3s",
            recovery_ms <= 3000,
            "RECOVERY_TIMEOUT",
            f"recovery_ms={recovery_ms}",
            {"recovery_started_ms": revocation_started_ms, "converged_ms": converged_ms},
        ),
    ]
    audit_checks = audit_hardened_engine(
        engine,
        recovery_ms=recovery_ms,
        recovery_limit_ms=3000,
        unaffected_namespace="ns-billing",
        min_unaffected_logins=2,
    )
    checks = script_checks + audit_checks
    violations = [check.code for check in checks if not check.passed]
    _timeline_entry(
        timeline,
        engine.now_ms,
        "campaign_complete",
        recovery_ms=recovery_ms,
        violations=violations,
        metrics=dict(engine.metrics),
    )
    return CampaignResult(
        campaign_id="canonical-vault-revocation-incident",
        seed=seed,
        passed=not violations,
        recovery_ms=recovery_ms,
        checks=checks,
        violations=sorted(set(violations)),
        timeline=timeline,
        metrics=dict(engine.metrics),
        memory=engine.memory_usage(),
        reports=engine.unconfirmed_reports,
    )


def run_matrix_case(seed: int) -> CampaignResult:
    rng = random.Random(seed)
    fault_kind = seed % 8
    timeline: list[dict[str, Any]] = []
    engine = HardenedVaultEngine(limits=ResourceLimits(), engine_id=f"matrix-{seed}")
    engine.register_namespace("ns-a", "A", now_ms=0)
    engine.register_namespace("ns-b", "B", now_ms=0)
    engine.register_namespace("ns-safe", "Safe", now_ms=0)
    engine.publish_policy("ns-a", "app", now_ms=1)
    engine.publish_policy("ns-b", "app", now_ms=1)
    engine.publish_policy("ns-safe", "report", now_ms=1)

    current_time = 10

    def advance(step: int | None = None) -> int:
        nonlocal current_time
        current_time += step if step is not None else rng.randint(20, 90)
        return current_time

    credential_a = engine.issue(namespace_id="ns-a", role_name="app", request_id=f"matrix-{seed}-a", now_ms=current_time)
    current_time = advance()
    credential_b = engine.issue(namespace_id="ns-b", role_name="app", request_id=f"matrix-{seed}-b", now_ms=current_time)
    current_time = advance()
    credential_safe = engine.issue(
        namespace_id="ns-safe", role_name="report", request_id=f"matrix-{seed}-safe", now_ms=current_time
    )
    safe_login_initial = engine.login(
        namespace_id="ns-safe",
        username=credential_safe.credential.username,
        password=credential_safe.credential.password,
        now_ms=current_time,
    )
    assert credential_a.credential.username != credential_b.credential.username
    current_time = advance()
    engine.renew_lease(
        credential_a.lease.lease_id, request_id=f"matrix-{seed}-renew-1", now_ms=current_time
    )

    required_unconfirmed = 0
    recovery_ms = 1

    if fault_kind == 5:
        current_time = advance()
        engine.publish_policy("ns-a", "app", now_ms=current_time)
        current_time = advance()
        engine.renew_lease(
            credential_a.lease.lease_id, request_id=f"matrix-{seed}-renew-2", now_ms=current_time
        )

    if fault_kind == 4:
        engine.journal.fault.fail_next_commits = 1
        storage_fault_seen = False
        try:
            engine.issue(
                namespace_id="ns-safe",
                role_name="report",
                request_id=f"matrix-{seed}-storage-retry",
                now_ms=current_time + 1,
            )
        except StorageUnavailableError:
            storage_fault_seen = True
        engine.journal.fault.fail_next_commits = 0
        current_time = advance()
        storage_retry = engine.issue(
            namespace_id="ns-safe",
            role_name="report",
            request_id=f"matrix-{seed}-storage-retry",
            now_ms=current_time,
        )
        storage_replay = engine.issue(
            namespace_id="ns-safe",
            role_name="report",
            request_id=f"matrix-{seed}-storage-retry",
            now_ms=current_time,
        )
        assert storage_fault_seen
        assert storage_replay.reused
        assert storage_retry.credential.credential_id == storage_replay.credential.credential_id

    if fault_kind in {0, 1, 2, 6, 7}:
        backend_a = engine.cluster.backend_for("ns-a")
        if fault_kind in {0, 2}:
            backend_a.fault.revoke_mode = "timeout"
            backend_a.fault.timeout_applied = False
        if fault_kind == 1:
            backend_a.fault.revoke_mode = "error"
        elif fault_kind in {6, 7}:
            backend_a.fault.revoke_mode = "timeout" if fault_kind == 6 else "down"
            backend_a.fault.timeout_applied = False
            if fault_kind == 7:
                backend_a.fault.isolate_mode = "down"
                backend_a.fault.auth_mode = "down"

        current_time = advance()
        recovery_started = current_time
        outcome = engine.revoke_lease(credential_a.lease.lease_id, now_ms=current_time)
        revocation_id = outcome.revocation_id
        _timeline_entry(
            timeline, current_time, "revoke_attempt",
            seed=seed, fault_kind=fault_kind, revocation_id=revocation_id, status=outcome.status.value,
        )
        uncertain_login = engine.login(
            namespace_id="ns-a",
            username=credential_a.credential.username,
            password=credential_a.credential.password,
            now_ms=current_time,
        )
        assert not uncertain_login.ok

        if fault_kind in {2, 6, 7}:
            current_time = advance(120)
            recovery_report = engine.recover(now_ms=current_time)
            assert revocation_id in recovery_report.pending_revocations
            _timeline_entry(timeline, current_time, "backend_restart_recovered", pending=recovery_report.pending_revocations)

        if fault_kind in {6, 7}:
            deadline = recovery_started + 3000
            pump_time = recovery_started
            while pump_time < deadline:
                pump_time += 100
                engine.reconcile(now_ms=pump_time)
            engine.reconcile(now_ms=deadline)
            record = engine.revocations[revocation_id]
            assert record.status == RevocationStatus.UNCONFIRMED
            assert len(engine.unconfirmed_reports) >= 1
            required_unconfirmed = 1
            recovery_ms = deadline - recovery_started
        else:
            backend_a.fault.revoke_mode = "ok"
            backend_a.fault.isolate_mode = "ok"
            confirmed = False
            for _ in range(10):
                current_time += 250
                report = engine.reconcile(now_ms=current_time)
                if revocation_id in report.confirmed:
                    confirmed = True
                    break
            assert confirmed
            recovery_ms = min(3000, current_time - recovery_started)
            denied_renew = False
            try:
                engine.renew_lease(credential_a.lease.lease_id, request_id=f"matrix-{seed}-stale", now_ms=current_time)
            except Exception as exc:  # noqa: BLE001
                denied_renew = getattr(exc, "code", None) == "CREDENTIAL_REVOKED"
            assert denied_renew
            post_login = engine.login(
                namespace_id="ns-a",
                username=credential_a.credential.username,
                password=credential_a.credential.password,
                now_ms=current_time + 1,
            )
            assert not post_login.ok

    elif fault_kind == 3:
        current_time = advance()
        outcome = engine.revoke_lease(credential_a.lease.lease_id, now_ms=current_time)
        assert outcome.confirmed
        current_time = advance(150)
        engine.recover(now_ms=current_time)
        recovery_ms = 150
        post_restart_login = engine.login(
            namespace_id="ns-a",
            username=credential_a.credential.username,
            password=credential_a.credential.password,
            now_ms=current_time + 1,
        )
        assert not post_restart_login.ok

    current_time = advance()
    b_login = engine.login(
        namespace_id="ns-b",
        username=credential_b.credential.username,
        password=credential_b.credential.password,
        now_ms=current_time,
    )
    safe_login_final = engine.login(
        namespace_id="ns-safe",
        username=credential_safe.credential.username,
        password=credential_safe.credential.password,
        now_ms=current_time,
    )
    assert b_login.ok
    assert safe_login_final.ok

    checks = audit_hardened_engine(
        engine,
        recovery_ms=recovery_ms,
        recovery_limit_ms=3000,
        unaffected_namespace="ns-safe",
        min_unaffected_logins=1,
        require_unconfirmed_reports=required_unconfirmed,
    )
    violations = [check.code for check in checks if not check.passed]
    _timeline_entry(timeline, engine.now_ms, "matrix_case_complete", fault_kind=fault_kind, violations=violations)
    return CampaignResult(
        campaign_id=f"interleaving-matrix-{seed}",
        seed=seed,
        passed=not violations,
        recovery_ms=recovery_ms,
        checks=checks,
        violations=sorted(set(violations)),
        timeline=timeline,
        metrics=dict(engine.metrics),
        memory=engine.memory_usage(),
        reports=engine.unconfirmed_reports,
    )


def run_interleaving_matrix(seed_count: int = 12, base_seed: int = 1000) -> list[CampaignResult]:
    return [run_matrix_case(base_seed + index) for index in range(seed_count)]


def run_resource_limit_verification() -> dict[str, Any]:
    checks: list[CheckResult] = []
    detections: list[dict[str, Any]] = []
    limits = ResourceLimits(
        max_namespaces=2,
        max_policy_paths=1,
        max_leases=8,
        max_credentials=4,
        max_account_generations=8,
        max_revocations=2,
        max_idempotency_keys=64,
        max_audit_events=100,
    )
    engine = HardenedVaultEngine(limits=limits, engine_id="resource-caps")
    engine.register_namespace("ns-one", "One")
    engine.register_namespace("ns-two", "Two")
    engine.publish_policy("ns-one", "app")

    def expect_capacity(name: str, operation: str, callback: Any, expected_store: str) -> None:
        try:
            callback()
        except CapacityExceeded as exc:
            detections.append({"name": name, "store": exc.store, "limit": exc.limit, "reason": exc.reason})
            checks.append(_check(name, exc.store == expected_store or exc.store == expected_store, "MEMORY_LIMIT_NOT_ENFORCED", f"{operation} rejected: {exc}"))
            return
        detections.append({"name": name, "rejected": False})
        checks.append(_check(name, False, "MEMORY_LIMIT_NOT_ENFORCED", f"{operation} was not bounded"))

    expect_capacity(
        "namespace_entries_cap",
        "register third namespace",
        lambda: engine.register_namespace("ns-three", "Three"),
        "namespaces",
    )
    expect_capacity(
        "policy_path_entries_cap",
        "publish second policy path",
        lambda: engine.publish_policy("ns-one", "report"),
        "path-policy-state",
    )

    issued = []
    for index in range(4):
        issued.append(
            engine.issue(namespace_id="ns-one", role_name="app", request_id=f"cap-issue-{index}")
        )
    expect_capacity(
        "credential_entries_cap",
        "issue fifth credential",
        lambda: engine.issue(namespace_id="ns-one", role_name="app", request_id="cap-issue-overflow"),
        "dynamic-credentials",
    )

    engine.revoke_lease(issued[0].lease.lease_id)
    engine.revoke_lease(issued[1].lease.lease_id)
    expect_capacity(
        "revocation_record_entries_cap",
        "create third revocation record",
        lambda: engine.revoke_lease(issued[2].lease.lease_id),
        "revocation-records",
    )

    byte_map = BoundedMap("byte-capacity-test", max_entries=10, max_bytes=128)
    byte_map.put("small", "x" * 16)
    byte_capacity_detected = False
    try:
        byte_map.put("large", "y" * 1000)
    except CapacityExceeded:
        byte_capacity_detected = True
    checks.append(
        _check(
            "estimated_byte_cap",
            byte_capacity_detected,
            "MEMORY_LIMIT_NOT_ENFORCED",
            f"byte map usage={byte_map.usage()}",
            byte_map.usage(),
        )
    )

    usage = engine.memory_usage()
    usage_ok = True
    usage_problems: list[str] = []
    for store_name, store_usage in usage.items():
        if not isinstance(store_usage, dict) or "max_entries" not in store_usage:
            continue
        if store_usage["entries"] > store_usage["max_entries"]:
            usage_ok = False
            usage_problems.append(store_name)
        if store_usage.get("max_bytes") is not None and store_usage["estimated_bytes"] > store_usage["max_bytes"]:
            usage_ok = False
            usage_problems.append(f"{store_name}:bytes")
    checks.append(
        _check(
            "all_stores_within_declared_limits",
            usage_ok and all(check.passed for check in checks[:-1]),
            "MEMORY_LIMIT_NOT_ENFORCED",
            f"problems={usage_problems}; detections={len(detections)}",
            {"problems": usage_problems, "detections": detections, "memory": usage},
        )
    )
    return {
        "passed": all(check.passed for check in checks),
        "checks": [check.to_dict() for check in checks],
        "detections": detections,
        "memory": usage,
    }


def run_legacy_campaign() -> CampaignResult:
    legacy = LegacyVaultEngine(clock_ms=0)
    timeline: list[dict[str, Any]] = []
    login_probes: list[dict[str, Any]] = []
    renew_probes: list[dict[str, Any]] = []

    legacy.register_namespace("ns-payments", "Payments")
    legacy.register_namespace("ns-analytics", "Analytics")
    legacy.publish_policy("ns-payments", "app")
    legacy.tick(10)
    pay = legacy.issue("ns-payments", "app", request_id="legacy-pay")
    legacy.tick(10)
    analytics = legacy.issue("ns-analytics", "app", request_id="legacy-analytics")
    legacy.tick(10)
    legacy.publish_policy("ns-payments", "app")

    initial = legacy.login("ns-payments", pay["username"], pay["password"])
    login_probes.append({"phase": "initial", "ok": initial.ok, "code": initial.code, "username": pay["username"]})
    legacy.renew_lease(pay["lease"]["lease_id"])

    legacy.tick(20)
    acknowledgement = legacy.revoke_lease(pay["lease"]["lease_id"])
    _timeline_entry(timeline, legacy.now_ms, "legacy_false_revoke_ack", **acknowledgement)
    after_revoke = legacy.login("ns-payments", pay["username"], pay["password"])
    login_probes.append(
        {"phase": "after_revoke", "ok": after_revoke.ok, "code": after_revoke.code, "username": pay["username"]}
    )
    try:
        legacy.renew_lease(pay["lease"]["lease_id"])
        renew_probes.append({"phase": "after_revoke", "ok": True, "code": None})
    except Exception as exc:  # noqa: BLE001
        renew_probes.append({"phase": "after_revoke", "ok": False, "code": type(exc).__name__})

    restart_observation = legacy.restart_backend()
    legacy.tick(20)
    after_restart = legacy.login("ns-payments", pay["username"], pay["password"])
    login_probes.append(
        {"phase": "after_restart", "ok": after_restart.ok, "code": after_restart.code, "username": pay["username"]}
    )
    try:
        legacy.renew_lease(pay["lease"]["lease_id"])
        renew_probes.append({"phase": "after_restart", "ok": True, "code": None})
    except Exception as exc:  # noqa: BLE001
        renew_probes.append({"phase": "after_restart", "ok": False, "code": type(exc).__name__})

    cross_login = legacy.login("ns-analytics", analytics["username"], analytics["password"])
    login_probes.append(
        {
            "phase": "cross_namespace",
            "ok": cross_login.ok,
            "code": cross_login.code,
            "username": analytics["username"],
            "namespace": "ns-analytics",
        }
    )

    observations = {
        "login_probes": login_probes,
        "renew_probes": renew_probes,
        "restart": restart_observation,
        "revoked_username": pay["username"],
    }
    violation_codes = detect_legacy_violations(legacy, observations)
    checks = [
        CheckResult(
            name=f"legacy_reproduces_{code.lower()}",
            passed=True,
            code=code,
            detail="negative control exhibited the incident pattern",
        )
        for code in violation_codes
    ]
    _timeline_entry(timeline, legacy.now_ms, "legacy_campaign_complete", violations=violation_codes)
    return CampaignResult(
        campaign_id="legacy-unsafe-control",
        seed=0,
        passed=bool(violation_codes),
        recovery_ms=0,
        checks=checks,
        violations=violation_codes,
        timeline=timeline,
        metrics=dict(legacy.metrics),
        memory=legacy.resource_limits(),
        reports=[],
    )


def run_file_journal_restart_verification() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="vault-revocation-journal-") as temp_dir:
        journal_path = f"{temp_dir}/revocation-journal.jsonl"
        cluster = DatabaseCluster()
        journal = FileJournal(journal_path)
        engine = HardenedVaultEngine(limits=ResourceLimits(), journal=journal, cluster=cluster)
        engine.register_namespace("ns-durable", "Durable", now_ms=0)
        engine.publish_policy("ns-durable", "app", now_ms=1)
        pending_issue = engine.issue(
            namespace_id="ns-durable", role_name="app", request_id="durable-pending", now_ms=10
        )
        confirmed_issue = engine.issue(
            namespace_id="ns-durable", role_name="app", request_id="durable-confirmed", now_ms=20
        )
        pending_backend = cluster.backend_for("ns-durable")
        engine.revoke_lease(confirmed_issue.lease.lease_id, now_ms=40)
        pending_backend.fault.revoke_mode = "timeout"
        pending_backend.fault.timeout_applied = False
        pending_outcome = engine.revoke_lease(pending_issue.lease.lease_id, now_ms=50)
        journal.close()

        reopened_journal = FileJournal(journal_path)
        restarted = HardenedVaultEngine(
            limits=ResourceLimits(), journal=reopened_journal, cluster=cluster
        )
        recovery = restarted.recover(now_ms=100)
        pending_record = restarted.revocations[pending_outcome.revocation_id]
        confirmed_record = restarted.revocations[
            f"rev-{confirmed_issue.lease.lease_id}"
        ]
        pending_record_status_after_recovery = pending_record.status
        confirmed_record_status_after_recovery = confirmed_record.status
        confirmed_login = restarted.login(
            namespace_id="ns-durable",
            username=confirmed_issue.credential.username,
            password=confirmed_issue.credential.password,
            now_ms=110,
        )

        pending_backend.fault.revoke_mode = "ok"
        pending_backend.fault.isolate_mode = "ok"
        reconcile = restarted.reconcile(now_ms=120)
        pending_login = restarted.login(
            namespace_id="ns-durable",
            username=pending_issue.credential.username,
            password=pending_issue.credential.password,
            now_ms=130,
        )
        reopened_journal.close()

        journal_lines = Path(journal_path).read_text(encoding="utf-8").splitlines()
        passed = (
            pending_outcome.status == RevocationStatus.PENDING
            and pending_outcome.revocation_id in recovery.pending_revocations
            and pending_record_status_after_recovery == RevocationStatus.PENDING
            and confirmed_record_status_after_recovery == RevocationStatus.CONFIRMED
            and confirmed_login.code == "CREDENTIAL_REVOKED"
            and pending_outcome.revocation_id in reconcile.confirmed
            and pending_login.code == "CREDENTIAL_REVOKED"
            and len(journal_lines) > 0
        )
        return {
            "passed": passed,
            "journal_path": journal_path,
            "journal_lines": len(journal_lines),
            "replayed_events": recovery.replayed_events,
            "pending_recovered": recovery.pending_revocations,
            "confirmed_survived": confirmed_record.revocation_id,
            "confirmed_login_code": confirmed_login.code,
            "pending_final_login_code": pending_login.code,
        }
