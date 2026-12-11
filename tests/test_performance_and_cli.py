import json
import tempfile
import unittest
from pathlib import Path

from vault_dynamic_secret_validator.acceptance import main, run_acceptance
from vault_dynamic_secret_validator.performance import deterministic_slo_model, percentile


class PerformanceAndCliTests(unittest.TestCase):
    def test_percentile_nearest_rank(self) -> None:
        self.assertEqual(percentile([1, 2, 3, 4], 99), 4)
        self.assertEqual(percentile([10, 20, 30], 50), 20)
        self.assertEqual(percentile([], 99), 0.0)

    def test_deterministic_slo_meets_required_bounds(self) -> None:
        model = deterministic_slo_model(operations=1000, seed=42)
        self.assertGreaterEqual(model["throughput_ratio"], 0.75)
        self.assertLessEqual(model["p99_overhead_ratio"], 1.15)
        self.assertTrue(model["throughput_gate_passed"])
        self.assertTrue(model["p99_gate_passed"])
        self.assertTrue(model["passed"])

    def test_acceptance_writes_machine_readable_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report = run_acceptance(
                quick=True,
                output_dir=directory,
                include_wall_benchmark=False,
                matrix_seeds=4,
            )
            result_path = Path(directory) / "result.json"
            report_path = Path(directory) / "vault-dynamic-secret-revocation-report.json"
            trace_path = Path(directory) / "campaign-trace.jsonl"
            self.assertTrue(result_path.exists())
            self.assertTrue(report_path.exists())
            self.assertTrue(trace_path.exists())
            result = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertTrue(result["passed"], result["gates"])
            self.assertTrue(report["gates"]["overall_passed"])
            trace_lines = trace_path.read_text(encoding="utf-8").splitlines()
            self.assertGreater(len(trace_lines), 0)

    def test_cli_demo_and_quick_acceptance(self) -> None:
        self.assertEqual(main(["demo"]), 0)
        with tempfile.TemporaryDirectory() as directory:
            exit_code = main(
                [
                    "acceptance",
                    "--quick",
                    "--matrix-seeds",
                    "2",
                    "--no-wall-benchmark",
                    "--output",
                    directory,
                ]
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue((Path(directory) / "result.json").exists())

    def test_cli_benchmark_model_only(self) -> None:
        self.assertEqual(main(["benchmark", "--no-wall"]), 0)


if __name__ == "__main__":
    unittest.main()
