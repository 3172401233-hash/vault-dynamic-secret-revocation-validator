from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import StorageUnavailableError


@dataclass
class JournalEvent:
    sequence: int
    event_type: str
    at_ms: int
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "event_type": self.event_type,
            "at_ms": self.at_ms,
            "payload": self.payload,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "JournalEvent":
        return cls(
            sequence=int(data["sequence"]),
            event_type=data["event_type"],
            at_ms=int(data.get("at_ms", 0)),
            payload=data.get("payload", {}),
        )


@dataclass
class JournalFault:
    fail_next_commits: int = 0
    always_fail: bool = False

    def before_commit(self) -> None:
        if self.always_fail:
            raise StorageUnavailableError("injected storage backend failure")
        if self.fail_next_commits > 0:
            self.fail_next_commits -= 1
            raise StorageUnavailableError("injected transient journal commit failure")


class Journal:
    def __init__(self) -> None:
        self._events: list[JournalEvent] = []
        self._next_sequence = 1
        self.fault = JournalFault()

    def commit(self, event_type: str, payload: dict[str, Any], at_ms: int = 0) -> JournalEvent:
        self.fault.before_commit()
        event = JournalEvent(
            sequence=self._next_sequence,
            event_type=event_type,
            at_ms=at_ms,
            payload=payload,
        )
        self._next_sequence += 1
        self._events.append(event)
        self.persist_event(event)
        return event

    def persist_event(self, event: JournalEvent) -> None:
        return None

    def events(self) -> list[JournalEvent]:
        return list(self._events)

    def __len__(self) -> int:
        return len(self._events)


class MemoryJournal(Journal):
    pass


class FileJournal(Journal):
    def __init__(self, path: str | Path):
        super().__init__()
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                event = JournalEvent.from_dict(json.loads(line))
                self._events.append(event)
                self._next_sequence = max(self._next_sequence, event.sequence + 1)
        self._handle = self.path.open("a", encoding="utf-8")

    def persist_event(self, event: JournalEvent) -> None:
        self._handle.write(json.dumps(event.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")
        self._handle.flush()
        os.fsync(self._handle.fileno())

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.close()

    def __enter__(self) -> "FileJournal":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()
