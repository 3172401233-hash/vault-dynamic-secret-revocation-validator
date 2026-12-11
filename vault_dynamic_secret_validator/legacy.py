from __future__ import annotations

import uuid
from collections import defaultdict
from typing import Any

from .database import LegacySharedDatabase


class LegacyVaultEngine:
    """Deliberately unsafe reference used as the negative control.

    It keeps revocation queue state only in process memory, derives usernames
    without a namespace qualifier, returns revoke acknowledgement before
    database confirmation, and does not bind credentials to policy or account
    generations.
    """

    def __init__(self, clock_ms: int = 0):
        self.now_ms = clock_ms
        self.database = LegacySharedDatabase()
        self.namespaces: dict[str, dict[str, Any]] = {}
        self.policies: dict[str, dict[str, Any]] = {}
        self.leases: dict[str, dict[str, Any]] = {}
        self.credentials: dict[str, dict[str, Any]] = {}
        self.pending_revocations: list[dict[str, Any]] = []
        self.revocation_acks: list[dict[str, Any]] = []
        self.renewals: list[dict[str, Any]] = []
        self.audit: list[dict[str, Any]] = []
        self.restart_count = 0
        self.namespace_role_sequence: dict[tuple[str, str], int] = defaultdict(int)
        self.metrics: dict[str, int] = defaultdict(int)

    def tick(self, delta_ms: int) -> int:
        self.now_ms += delta_ms
        return self.now_ms

    def _audit(self, event_type: str, message: str, **details: Any) -> None:
        self.audit.append(
            {"at_ms": self.now_ms, "event_type": event_type, "message": message, "details": details}
        )
        self.metrics[f"audit_{event_type}"] += 1

    def register_namespace(self, namespace_id: str, name: str | None = None) -> dict[str, Any]:
        namespace = {"namespace_id": namespace_id, "name": name or namespace_id, "created_at_ms": self.now_ms}
        self.namespaces[namespace_id] = namespace
        return namespace

    def publish_policy(
        self,
        namespace_id: str,
        role_name: str,
        *,
        lease_ttl_ms: int = 3_600_000,
    ) -> dict[str, Any]:
        current = self.policies.get(role_name)
        version = (current["version"] + 1) if current else 1
        policy = {
            "role_name": role_name,
            "version": version,
            "lease_ttl_ms": lease_ttl_ms,
            "published_for_namespace": namespace_id,
            "published_at_ms": self.now_ms,
        }
        self.policies[role_name] = policy
        self._audit("LEGACY_POLICY_PUBLISHED", f"role policy {role_name} v{version}", namespace=namespace_id)
        return policy

    def issue(self, namespace_id: str, role_name: str, *, request_id: str | None = None) -> dict[str, Any]:
        self.metrics["issues"] += 1
        sequence_key = (namespace_id, role_name)
        self.namespace_role_sequence[sequence_key] += 1
        sequence = self.namespace_role_sequence[sequence_key]
        username = f"vault_{role_name}_{sequence}"
        password = f"legacy-pw-{uuid.uuid4().hex}"
        account = self.database.create_account(username, password, namespace_id, self.now_ms)
        password = account["password"]
        credential_id = f"legacy-cred-{len(self.credentials) + 1:04d}"
        lease_id = f"legacy-lease-{len(self.leases) + 1:04d}"
        policy = self.policies.get(role_name, {"version": 0, "lease_ttl_ms": 3_600_000})
        credential = {
            "credential_id": credential_id,
            "lease_id": lease_id,
            "namespace_id": namespace_id,
            "role_name": role_name,
            "username": username,
            "password": password,
            "request_id": request_id or f"legacy-req-{uuid.uuid4().hex[:8]}",
            "issued_at_ms": self.now_ms,
            "expires_at_ms": self.now_ms + int(policy.get("lease_ttl_ms", 3_600_000)),
            "state": "active",
            "policy_version": None,
            "account_generation_id": None,
        }
        lease = {
            "lease_id": lease_id,
            "credential_id": credential_id,
            "namespace_id": namespace_id,
            "role_name": role_name,
            "username": username,
            "issued_at_ms": self.now_ms,
            "expires_at_ms": credential["expires_at_ms"],
            "ttl_ms": int(policy.get("lease_ttl_ms", 3_600_000)),
            "renew_count": 0,
            "state": "active",
            "policy_version": None,
            "revoke_requested": False,
        }
        self.credentials[credential_id] = credential
        self.leases[lease_id] = lease
        self._audit(
            "LEGACY_CREDENTIAL_ISSUED",
            f"issued {username}",
            namespace=namespace_id,
            credential_id=credential_id,
            lease_id=lease_id,
        )
        return {"credential": credential, "lease": lease, "username": username, "password": password}

    def renew_lease(self, lease_id: str) -> dict[str, Any]:
        lease = self.leases.get(lease_id)
        if lease is None:
            raise KeyError(f"lease {lease_id} not found")
        lease["renew_count"] += 1
        lease["expires_at_ms"] = self.now_ms + lease["ttl_ms"]
        self.renewals.append({"lease_id": lease_id, "at_ms": self.now_ms, "renew_count": lease["renew_count"]})
        self.metrics["renewals"] += 1
        self._audit("LEGACY_LEASE_RENEWED", f"renewed {lease_id}", lease_id=lease_id)
        return lease

    def revoke_lease(self, lease_id: str) -> dict[str, Any]:
        lease = self.leases.get(lease_id)
        if lease is None:
            raise KeyError(f"lease {lease_id} not found")
        credential = self.credentials[lease["credential_id"]]
        revocation_id = f"legacy-rev-{len(self.revocation_acks) + 1:04d}"
        record = {
            "revocation_id": revocation_id,
            "lease_id": lease_id,
            "credential_id": credential["credential_id"],
            "username": credential["username"],
            "password": credential["password"],
            "namespace_id": lease["namespace_id"],
            "created_at_ms": self.now_ms,
            "status": "queued_in_memory",
            "db_confirmed": False,
        }
        self.pending_revocations.append(record)
        acknowledgement = {
            "revocation_id": revocation_id,
            "lease_id": lease_id,
            "success": True,
            "acknowledged_at_ms": self.now_ms,
            "db_confirmed": False,
        }
        self.revocation_acks.append(acknowledgement)
        lease["revoke_requested"] = True
        credential["revoke_requested"] = True
        self._audit(
            "LEGACY_REVOCATION_ACK",
            f"returned success for {revocation_id} without database confirmation",
            lease_id=lease_id,
            revocation_id=revocation_id,
        )
        return acknowledgement

    def process_pending_revocations(self, *, fail_database: bool = False) -> list[dict[str, Any]]:
        processed = []
        for record in list(self.pending_revocations):
            if fail_database:
                record["last_error"] = "injected database failure swallowed by worker"
                processed.append(record)
                continue
            self.database.revoke(record["username"], self.now_ms)
            record["status"] = "confirmed"
            record["db_confirmed"] = True
            self.pending_revocations.remove(record)
            processed.append(record)
        return processed

    def restart_backend(self) -> dict[str, int]:
        self.restart_count += 1
        lost = len(self.pending_revocations)
        pending_before = lost
        self.pending_revocations.clear()
        self._audit("LEGACY_BACKEND_RESTART", "restarted backend; in-memory revocation queue cleared", lost_pending=lost)
        return {
            "restart_count": self.restart_count,
            "lost_pending_revocations": lost,
            "pending_before": pending_before,
            "pending_after": len(self.pending_revocations),
        }

    def login(self, namespace_id: str, username: str, password: str) -> Any:
        return self.database.login(username, password, namespace_id, self.now_ms)

    def resource_limits(self) -> dict[str, Any]:
        return {
            "leases": {"entries": len(self.leases), "max_entries": None},
            "credentials": {"entries": len(self.credentials), "max_entries": None},
            "pending_revocations": {"entries": len(self.pending_revocations), "max_entries": None},
            "policies": {"entries": len(self.policies), "max_entries": None},
        }
