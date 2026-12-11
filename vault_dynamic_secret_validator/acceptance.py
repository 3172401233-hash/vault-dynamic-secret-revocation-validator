from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .performance import run_performance_suite
from .scenario import (
    run_canonical_campaign,
    run_file_journal_restart_verification,
    run_interleaving_matrix,
    run_legacy_campaign,
    run_resource_limit_verification,
)

REPORT_NAME = "vault-dynamic-secret-revocation-report.json"
RESULT_NAME = "result.json"
TRACE_NAME = "campaign-trace.jsonl"

EXPECTED_LEGACY_CODES = {
    "CROSS_NAMESPACE_USERNAME_REUSE",
    "REVOCATION_ACK_WITHOUT_CONFIRMATION",
    "OLD_CREDENTIAL_LOGIN_AFTER_REVOKE",
    "OLD_CREDENTIAL_REUSED_AFTER_RESTART",
    "PENDING_REVOCATION_LOST_ON_RESTART",
    "STALE_LEASE_RENEWED",
    "POLICY_PATH_BINDING_MISSING",
    "POLICY_CROSS_NAMESPACE_LEAK",
    "MEMORY_LIMIT_NOT_ENFORCED",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def _check_passed(campaign: Any, check_name: str) -> bool:
    return any(check.name == check_name and check.passed for check in campaign.checks)


def _all_checks_passed(campaigns: list[Any], check_name: str) -> bool:
    return all(_check_passed(campaign, check_name) for campaign in campaigns)


def resolve_uid(output_dir: Path) -> str:
    workspace_path = output_dir / "workspace.json"
    if workspace_path.exists():
        try:
            workspace = json.loads(workspace_path.read_text(encoding="utf-8"))
            if isinstance(workspace, dict) and workspace.get("uid"):
                return str(workspace["uid"])
        except json.JSONDecodeError:
            pass
    return os.environ.get("FEEDBACK_JOB_UID") or Path.cwd().name


def run_acceptance(
    *,
    quick: bool = False,
    output_dir: str | Path = "artifacts",
    write_report: bool = True,
    matrix_seeds: int | None = None,
    include_wall_benchmark: bool = False,
) -> dict[str, Any]:
    started_at = time.perf_counter()
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    uid = resolve_uid(output_path)
    matrix_count = matrix_seeds or (4 if quick else 24)

    canonical = run_canonical_campaign()
    matrix = run_interleaving_matrix(matrix_count)
    legacy = run_legacy_campaign()
    resources = run_resource_limit_verification()
    durability = run_file_journal_restart_verification()
    performance = run_performance_suite(include_wall=include_wall_benchmark)

    all_hardened_campaigns = [canonical, *matrix]
    hardened_passed = all(campaign.passed for campaign in all_hardened_campaigns)
    matrix_passed = all(campaign.passed for campaign in matrix)
    recovery_max_ms = max([campaign.recovery_ms for campaign in all_hardened_campaigns] + [0])
    recovery_gate_passed = recovery_max_ms <= 3000

    legacy_codes = set(legacy.violations)
    naive_reproduces = EXPECTED_LEGACY_CODES.issubset(legacy_codes)

    namespace_gate_passed = _all_checks_passed(
        all_hardened_campaigns, "namespace_and_account_isolation"
    )
    binding_gate_passed = _all_checks_passed(
        all_hardened_campaigns, "unique_lease_namespace_role_account_binding"
    )
    revocation_gate_passed = _all_checks_passed(
        all_hardened_campaigns, "durable_revocation_and_isolation"
    )
    policy_gate_passed = _all_checks_passed(
        all_hardened_campaigns, "atomic_namespace_scoped_policy_binding"
    )
    unaffected_gate_passed = _check_passed(canonical, "unaffected_namespace_authorization") and (
        _check_passed(canonical, "unaffected_namespace_authorization")
    )
    matrix_unaffected_passed = _all_checks_passed(matrix, "unaffected_namespace_authorization")
    unconfirmed_report_passed = any(campaign.reports for campaign in matrix)

    slo_model = performance["slo_model"]
    wall = performance.get("wall_benchmark")
    gates = {
        "uid": uid,
        "quick": quick,
        "hardened_campaigns_passed": hardened_passed,
        "canonical_passed": canonical.passed,
        "matrix_seed_count": matrix_count,
        "interleaving_matrix_passed": matrix_passed,
        "matrix_failed_seeds": [
            {"seed": campaign.seed, "violations": campaign.violations}
            for campaign in matrix
            if not campaign.passed
        ],
        "unique_binding_gate_passed": binding_gate_passed,
        "namespace_isolation_gate_passed": namespace_gate_passed,
        "revocation_durability_gate_passed": revocation_gate_passed,
        "policy_binding_gate_passed": policy_gate_passed,
        "unaffected_namespace_gate_passed": unaffected_gate_passed and matrix_unaffected_passed,
        "unconfirmed_reports_generated": unconfirmed_report_passed,
        "file_journal_restart_passed": durability["passed"],
        "resource_caps_passed": bool(resources["passed"]),
        "naive_baseline_reproduces_incident": naive_reproduces,
        "naive_violation_codes": legacy.violations,
        "expected_naive_violation_codes": sorted(EXPECTED_LEGACY_CODES),
        "recovery_max_ms": recovery_max_ms,
        "recovery_limit_ms": 3000,
        "recovery_gate_passed": recovery_gate_passed,
        "throughput_ratio": slo_model["throughput_ratio"],
        "throughput_floor_ratio": slo_model["throughput_floor_ratio"],
        "throughput_gate_passed": slo_model["throughput_gate_passed"],
        "p99_overhead_ratio": slo_model["p99_overhead_ratio"],
        "p99_limit_ratio": slo_model["p99_limit_ratio"],
        "p99_gate_passed": slo_model["p99_gate_passed"],
        "deterministic_slo_gate_passed": performance["model_gate_passed"],
        "wall_benchmark_passed": None if wall is None else wall["passed"],
        "wall_throughput_ratio": None if wall is None else wall["throughput_ratio"],
        "wall_p99_overhead_ratio": None if wall is None else wall["p99_overhead_ratio"],
    }
    gates["overall_passed"] = all(
        [
            hardened_passed,
            matrix_passed,
            binding_gate_passed,
            namespace_gate_passed,
            revocation_gate_passed,
            policy_gate_passed,
            unaffected_gate_passed,
            matrix_unaffected_passed,
            durability["passed"],
            bool(resources["passed"]),
            naive_reproduces,
            recovery_gate_passed,
            performance["model_gate_passed"],
        ]
    )

    report = {
        "schema": "vault-dynamic-secret-revocation-validator/report-v1",
        "generated_at_utc": _utc_now(),
        "uid": uid,
        "python": sys.version.split()[0],
        "dependencies": {"third_party": []},
        "thresholds": performance["thresholds"],
        "gates": gates,
        "canonical": canonical.to_dict(),
        "interleaving_matrix": {
            "seed_count": matrix_count,
            "results": [campaign.to_dict() for campaign in matrix],
        },
        "legacy_negative_control": legacy.to_dict(),
        "resource_limits": resources,
        "file_journal_restart": durability,
        "performance": performance,
        "duration_seconds": round(time.perf_counter() - started_at, 3),
    }

    result = {
        "uid": uid,
        "passed": gates["overall_passed"],
        "quick": quick,
        "gates": gates,
        "report": str((output_path / REPORT_NAME).resolve()),
        "generated_at": report["generated_at_utc"],
        "duration_seconds": report["duration_seconds"],
    }

    if write_report:
        _write_json(output_path / REPORT_NAME, report)
        _write_json(output_path / RESULT_NAME, result)
        trace_path = output_path / TRACE_NAME
        with trace_path.open("w", encoding="utf-8") as handle:
            for campaign in [canonical, *matrix, legacy]:
                for event in campaign.timeline:
                    record = {"campaign_id": campaign.campaign_id, "seed": campaign.seed, **event}
                    handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vault-dynamic-secret-validator",
        description="Deterministic Vault dynamic-secret revocation safety validator",
    )
    subparsers = parser.add_subparsers(dest="command")

    acceptance_parser = subparsers.add_parser("acceptance", help="run full acceptance suite")
    acceptance_parser.add_argument("--quick", action="store_true", help="run fewer interleaving seeds")
    acceptance_parser.add_argument("--output", default="artifacts", help="report output directory")
    acceptance_parser.add_argument("--matrix-seeds", type=int, default=None)
    acceptance_parser.add_argument(
        "--with-wall-benchmark",
        action="store_true",
        help="include shared-host wall benchmark; deterministic SLO model remains the gate",
    )
    acceptance_parser.add_argument("--no-wall-benchmark", action="store_true", help=argparse.SUPPRESS)

    demo_parser = subparsers.add_parser("demo", help="run the canonical incident campaign")
    demo_parser.add_argument("--json", action="store_true")

    matrix_parser = subparsers.add_parser("chaos", help="run interleaving matrix")
    matrix_parser.add_argument("--cases", type=int, default=12)

    benchmark_parser = subparsers.add_parser("benchmark", help="run SLO model and wall benchmark")
    benchmark_parser.add_argument("--no-wall", action="store_true")

    args = parser.parse_args(argv)
    if args.command is None:
        report = run_acceptance()
        gates = report["gates"]
        print(
            f"[acceptance] overall_passed={gates['overall_passed']} "
            f"recovery_max_ms={gates['recovery_max_ms']} "
            f"throughput_ratio={gates['throughput_ratio']} "
            f"p99_ratio={gates['p99_overhead_ratio']} "
            f"naive_codes={len(gates['naive_violation_codes'])}"
        )
        print(f"[acceptance] report={report['generated_at_utc']}")
        return 0 if gates["overall_passed"] else 1

    if args.command == "acceptance":
        report = run_acceptance(
            quick=args.quick,
            output_dir=args.output,
            matrix_seeds=args.matrix_seeds,
            include_wall_benchmark=args.with_wall_benchmark,
        )
        gates = report["gates"]
        print(
            f"[acceptance] overall_passed={gates['overall_passed']} "
            f"recovery_max_ms={gates['recovery_max_ms']} "
            f"throughput_ratio={gates['throughput_ratio']} "
            f"p99_ratio={gates['p99_overhead_ratio']} "
            f"naive_codes={len(gates['naive_violation_codes'])}"
        )
        print(f"[acceptance] report={report['generated_at_utc']}")
        return 0 if gates["overall_passed"] else 1

    if args.command == "demo":
        campaign = run_canonical_campaign()
        if args.json:
            print(json.dumps(campaign.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(f"canonical passed={campaign.passed} recovery_ms={campaign.recovery_ms}")
            for check in campaign.checks:
                marker = "PASS" if check.passed else "FAIL"
                print(f"  [{marker}] {check.name} ({check.code}): {check.detail}")
        return 0 if campaign.passed else 1

    if args.command == "chaos":
        results = run_interleaving_matrix(args.cases)
        for campaign in results:
            print(
                f"seed={campaign.seed} kind={campaign.seed % 8} passed={campaign.passed} "
                f"recovery_ms={campaign.recovery_ms} violations={campaign.violations}"
            )
        return 0 if all(campaign.passed for campaign in results) else 1

    if args.command == "benchmark":
        performance = run_performance_suite(include_wall=not args.no_wall)
        print(json.dumps(performance, ensure_ascii=False, indent=2))
        return 0 if performance["model_gate_passed"] else 1

    parser.error(f"unknown command {args.command}")
    return 2
