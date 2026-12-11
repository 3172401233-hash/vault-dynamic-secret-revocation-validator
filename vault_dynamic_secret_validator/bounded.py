from __future__ import annotations

import sys
from collections import deque
from dataclasses import dataclass, fields, is_dataclass
from typing import Any, Iterator


class CapacityExceeded(RuntimeError):
    def __init__(self, store: str, limit: Any, current: Any, reason: str):
        self.store = store
        self.limit = limit
        self.current = current
        self.reason = reason
        super().__init__(f"{store} capacity exceeded: {reason} (limit={limit}, current={current})")


def estimate_size(value: Any, seen: set[int] | None = None) -> int:
    if seen is None:
        seen = set()
    value_id = id(value)
    if value_id in seen:
        return 0
    if value is None or isinstance(value, (str, bytes, bytearray, int, float, bool)):
        return sys.getsizeof(value)
    seen.add(value_id)
    if isinstance(value, dict):
        return sys.getsizeof(value) + sum(
            estimate_size(key, seen) + estimate_size(item, seen) for key, item in value.items()
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return sys.getsizeof(value) + sum(estimate_size(item, seen) for item in value)
    if is_dataclass(value):
        return sys.getsizeof(value) + sum(
            estimate_size(getattr(value, field.name), seen) for field in fields(value)
        )
    return sys.getsizeof(value)


@dataclass(frozen=True)
class ResourceLimits:
    max_namespaces: int = 32
    max_policy_paths: int = 256
    max_policy_versions_per_path: int = 16
    max_leases: int = 4096
    max_credentials: int = 4096
    max_account_generations: int = 4096
    max_revocations: int = 2048
    max_idempotency_keys: int = 8192
    max_audit_events: int = 4096
    max_store_bytes: int = 64 * 1024 * 1024
    recovery_limit_ms: int = 3000
    throughput_floor_ratio: float = 0.75
    p99_limit_ratio: float = 1.15


class BoundedMap:
    def __init__(self, name: str, max_entries: int, max_bytes: int | None = None):
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._data: dict[str, Any] = {}
        self._weights: dict[str, int] = {}
        self.estimated_bytes = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.insert_rejections = 0

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __len__(self) -> int:
        return len(self._data)

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def keys(self) -> Any:
        return self._data.keys()

    def values(self) -> Any:
        return self._data.values()

    def items(self) -> Any:
        return self._data.items()

    def weight(self, key: str, value: Any) -> int:
        return estimate_size(key) + estimate_size(value)

    def check_put(self, key: str, value: Any) -> int:
        new_weight = self.weight(key, value)
        old_weight = self._weights.get(key, 0)
        if key not in self._data and len(self._data) >= self.max_entries:
            self.insert_rejections += 1
            raise CapacityExceeded(self.name, self.max_entries, len(self._data), "entries")
        projected_bytes = self.estimated_bytes - old_weight + new_weight
        if self.max_bytes is not None and projected_bytes > self.max_bytes:
            self.insert_rejections += 1
            raise CapacityExceeded(
                self.name, self.max_bytes, projected_bytes, "estimated-bytes"
            )
        return projected_bytes

    def put(self, key: str, value: Any) -> Any:
        projected_bytes = self.check_put(key, value)
        self._data[key] = value
        self._weights[key] = self.weight(key, value)
        self.estimated_bytes = projected_bytes
        self.peak_entries = max(self.peak_entries, len(self._data))
        self.peak_bytes = max(self.peak_bytes, self.estimated_bytes)
        return value

    def delete(self, key: str) -> None:
        if key not in self._data:
            return
        self.estimated_bytes -= self._weights.pop(key, 0)
        del self._data[key]

    def clear(self) -> None:
        self._data.clear()
        self._weights.clear()
        self.estimated_bytes = 0

    def usage(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "entries": len(self._data),
            "peak_entries": self.peak_entries,
            "max_entries": self.max_entries,
            "estimated_bytes": self.estimated_bytes,
            "peak_bytes": self.peak_bytes,
            "max_bytes": self.max_bytes,
            "insert_rejections": self.insert_rejections,
            "policy": "fail_closed",
        }


class BoundedEventLog:
    def __init__(self, name: str, max_events: int):
        self.name = name
        self.max_events = max_events
        self._events: deque[Any] = deque(maxlen=max_events)
        self.dropped_events = 0

    def add(self, event: Any) -> None:
        if len(self._events) >= self.max_events:
            self.dropped_events += 1
        self._events.append(event)

    def __iter__(self) -> Iterator[Any]:
        return iter(self._events)

    def __len__(self) -> int:
        return len(self._events)

    def clear(self) -> None:
        self._events.clear()

    def usage(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "entries": len(self._events),
            "max_entries": self.max_events,
            "dropped_events": self.dropped_events,
            "policy": "ring_buffer",
        }
