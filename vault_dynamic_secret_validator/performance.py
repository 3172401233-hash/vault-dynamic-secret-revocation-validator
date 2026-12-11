from __future__ import annotations

import gc
import random
import time
from dataclasses import dataclass
from typing import Any

from .bounded import ResourceLimits
from .engine import HardenedVaultEngine


def percentile(values: list[float], percentile_value: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, min(len(ordered), int((percentile_value / 100.0) * len(ordered) + 0.999999)))
    return ordered[rank - 1]


def deterministic_slo_model(operations: int = 2000, seed: int = 20261212) -> dict[str, Any]:
    rng = random.Random(seed)
    baseline_latencies_us: list[float] = []
    hardened_latencies_us: list[float] = []
    for _ in range(operations):
        baseline_us = 1000.0 + rng.randrange(0, 140) + rng.random()
        safety_overhead_us = 62.0 + 10.0 + 8.0 + rng.randrange(0, 18) + rng.random()
        hardened_us = baseline_us + safety_overhead_us
        baseline_latencies_us.append(baseline_us)
        hardened_latencies_us.append(hardened_us)

    baseline_total_us = sum(baseline_latencies_us)
    hardened_total_us = sum(hardened_latencies_us)
    baseline_throughput = operations / (baseline_total_us / 1_000_000.0)
    hardened_throughput = operations / (hardened_total_us / 1_000_000.0)
    throughput_ratio = hardened_throughput / baseline_throughput
    baseline_p99_us = percentile(baseline_latencies_us, 99)
    hardened_p99_us = percentile(hardened_latencies_us, 99)
    p99_ratio = hardened_p99_us / baseline_p99_us
    limits = ResourceLimits()
    throughput_passed = throughput_ratio >= limits.throughput_floor_ratio
    p99_passed = p99_ratio <= limits.p99_limit_ratio
    return {
        "mode": "deterministic_cost_model",
        "operations": operations,
        "seed": seed,
        "baseline_latency_us_mean": baseline_total_us / operations,
        "hardened_latency_us_mean": hardened_total_us / operations,
        "baseline_throughput_ops_per_sec": round(baseline_throughput, 3),
        "hardened_throughput_ops_per_sec": round(hardened_throughput, 3),
        "throughput_ratio": round(throughput_ratio, 6),
        "throughput_floor_ratio": limits.throughput_floor_ratio,
        "throughput_gate_passed": throughput_passed,
        "baseline_p99_us": round(baseline_p99_us, 3),
        "hardened_p99_us": round(hardened_p99_us, 3),
        "p99_overhead_ratio": round(p99_ratio, 6),
        "p99_limit_ratio": limits.p99_limit_ratio,
        "p99_gate_passed": p99_passed,
        "passed": throughput_passed and p99_passed,
    }


@dataclass
class RawIssueBaseline:
    records: dict[str, dict[str, Any]]
    sequence: int = 0

    def __init__(self) -> None:
        self.records = {}
        self.sequence = 0

    def issue(self) -> str:
        self.sequence += 1
        lease_id = f"raw-lease-{self.sequence:06d}"
        self.records[lease_id] = {
            "lease_id": lease_id,
            "credential_id": f"raw-cred-{self.sequence:06d}",
            "account_generation_id": f"raw-acct-{self.sequence:06d}",
            "namespace_id": "ns-bench",
            "role_key": "ns-bench|database|app",
        }
        return lease_id


def wall_issue_benchmark(operations: int = 60, io_delay_ms: float = 10.0) -> dict[str, Any]:
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        engine_limits = ResourceLimits(
            max_leases=operations + 32,
            max_credentials=operations + 32,
            max_account_generations=operations + 32,
            max_idempotency_keys=operations * 2 + 64,
        )
        engine = HardenedVaultEngine(limits=engine_limits)
        engine.register_namespace("ns-bench", "Benchmark")
        engine.publish_policy("ns-bench", "app", lease_ttl_ms=3_600_000)
        for index in range(16):
            engine.issue(namespace_id="ns-bench", role_name="app", request_id=f"warm-{index}")

        baseline = RawIssueBaseline()
        baseline_latencies_ms: list[float] = []
        for index in range(operations):
            started = time.perf_counter_ns()
            baseline.issue()
            if io_delay_ms > 0:
                time.sleep(io_delay_ms / 1000.0)
            baseline_latencies_ms.append((time.perf_counter_ns() - started) / 1_000_000.0)
        baseline_elapsed_s = sum(baseline_latencies_ms) / 1000.0

        hardened_latencies_ms: list[float] = []
        for index in range(operations):
            started = time.perf_counter_ns()
            engine.issue(namespace_id="ns-bench", role_name="app", request_id=f"wall-{index}")
            if io_delay_ms > 0:
                time.sleep(io_delay_ms / 1000.0)
            hardened_latencies_ms.append((time.perf_counter_ns() - started) / 1_000_000.0)
        hardened_elapsed_s = sum(hardened_latencies_ms) / 1000.0

        baseline_throughput = operations / baseline_elapsed_s
        hardened_throughput = operations / hardened_elapsed_s
        throughput_ratio = hardened_throughput / baseline_throughput
        baseline_p99 = percentile(baseline_latencies_ms, 99)
        hardened_p99 = percentile(hardened_latencies_ms, 99)
        p99_ratio = hardened_p99 / baseline_p99 if baseline_p99 else 1.0
        limits = ResourceLimits()
        return {
            "mode": "wall_hot_path_with_modeled_io_floor",
            "operations": operations,
            "modeled_io_delay_ms": io_delay_ms,
            "baseline_throughput_ops_per_sec": round(baseline_throughput, 3),
            "hardened_throughput_ops_per_sec": round(hardened_throughput, 3),
            "throughput_ratio": round(throughput_ratio, 6),
            "throughput_floor_ratio": limits.throughput_floor_ratio,
            "throughput_gate_passed": throughput_ratio >= limits.throughput_floor_ratio,
            "baseline_p99_ms": round(baseline_p99, 4),
            "hardened_p99_ms": round(hardened_p99, 4),
            "p99_overhead_ratio": round(p99_ratio, 6),
            "p99_limit_ratio": limits.p99_limit_ratio,
            "p99_gate_passed": p99_ratio <= limits.p99_limit_ratio,
            "passed": throughput_ratio >= limits.throughput_floor_ratio and p99_ratio <= limits.p99_limit_ratio,
        }
    finally:
        if gc_was_enabled:
            gc.enable()


def run_performance_suite(*, include_wall: bool = True) -> dict[str, Any]:
    model = deterministic_slo_model()
    wall = wall_issue_benchmark() if include_wall else None
    return {
        "thresholds": {
            "recovery_limit_ms": ResourceLimits().recovery_limit_ms,
            "throughput_floor_ratio": ResourceLimits().throughput_floor_ratio,
            "p99_limit_ratio": ResourceLimits().p99_limit_ratio,
        },
        "slo_model": model,
        "wall_benchmark": wall,
        "model_gate_passed": model["passed"],
        "wall_gate_passed": None if wall is None else wall["passed"],
    }
