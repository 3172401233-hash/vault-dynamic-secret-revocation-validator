import unittest

from vault_dynamic_secret_validator.bounded import (
    BoundedEventLog,
    BoundedMap,
    CapacityExceeded,
    ResourceLimits,
    estimate_size,
)


class BoundedResourceTests(unittest.TestCase):
    def test_entry_limit_is_hard_and_counted(self) -> None:
        store = BoundedMap("leases", max_entries=2, max_bytes=10_000)
        store.put("lease-1", {"id": "lease-1"})
        store.put("lease-2", {"id": "lease-2"})
        with self.assertRaises(CapacityExceeded) as context:
            store.put("lease-3", {"id": "lease-3"})
        self.assertEqual(context.exception.store, "leases")
        self.assertEqual(len(store), 2)
        self.assertEqual(store.insert_rejections, 1)
        usage = store.usage()
        self.assertEqual(usage["peak_entries"], 2)
        self.assertEqual(usage["policy"], "fail_closed")

        store.put("lease-1", {"id": "lease-1", "updated": True})
        self.assertEqual(len(store), 2)

    def test_byte_limit_is_real(self) -> None:
        store = BoundedMap("policy-state", max_entries=10, max_bytes=128)
        store.put("small", "x" * 8)
        with self.assertRaises(CapacityExceeded):
            store.put("large", "y" * 1000)
        self.assertLessEqual(store.estimated_bytes, 128)

    def test_event_ring_has_capacity(self) -> None:
        log = BoundedEventLog("audit", max_events=3)
        for index in range(5):
            log.add({"sequence": index})
        self.assertEqual(len(log), 3)
        self.assertEqual(log.dropped_events, 2)
        self.assertEqual([event["sequence"] for event in log], [2, 3, 4])

    def test_limits_include_required_slos(self) -> None:
        limits = ResourceLimits()
        self.assertEqual(limits.recovery_limit_ms, 3000)
        self.assertEqual(limits.throughput_floor_ratio, 0.75)
        self.assertEqual(limits.p99_limit_ratio, 1.15)
        self.assertGreater(limits.max_leases, 0)
        self.assertGreater(limits.max_credentials, 0)
        self.assertGreater(limits.max_revocations, 0)
        self.assertGreater(limits.max_policy_paths, 0)

    def test_estimate_size_handles_dataclasses(self) -> None:
        self.assertGreater(estimate_size({"a": "x" * 10}), 10)
        self.assertGreater(estimate_size([1, 2, 3]), 0)


if __name__ == "__main__":
    unittest.main()
