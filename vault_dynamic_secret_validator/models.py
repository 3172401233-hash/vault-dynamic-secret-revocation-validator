from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class NamespaceStatus(str, Enum):
    ACTIVE = "active"
    DISABLED = "disabled"


class PolicyOperation(str, Enum):
    ISSUE = "issue"
    RENEW = "renew"
    REVOKE = "revoke"
    LOGIN = "login"


class PolicyStatus(str, Enum):
    ACTIVE = "active"
    SUPERSEDED = "superseded"
    FENCED = "fenced"


class SecretState(str, Enum):
    ACTIVE = "active"
    REVOKING = "revoking"
    REVOKED = "revoked"
    EXPIRED = "expired"
    QUARANTINED = "quarantined"
    FENCED = "fenced"


class AccountState(str, Enum):
    ACTIVE = "active"
    REVOKE_PENDING = "revoke_pending"
    REVOKED = "revoked"
    QUARANTINED = "quarantined"
    UNKNOWN = "unknown"


class RevocationStatus(str, Enum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    UNCONFIRMED = "unconfirmed"


class ViolationCode:
    CROSS_NAMESPACE_USERNAME_REUSE = "CROSS_NAMESPACE_USERNAME_REUSE"
    BROKEN_UNIQUE_BINDING = "BROKEN_UNIQUE_BINDING"
    REVOCATION_ACK_WITHOUT_CONFIRMATION = "REVOCATION_ACK_WITHOUT_CONFIRMATION"
    OLD_CREDENTIAL_LOGIN_AFTER_REVOKE = "OLD_CREDENTIAL_LOGIN_AFTER_REVOKE"
    OLD_CREDENTIAL_REUSED_AFTER_RESTART = "OLD_CREDENTIAL_REUSED_AFTER_RESTART"
    PENDING_REVOCATION_LOST_ON_RESTART = "PENDING_REVOCATION_LOST_ON_RESTART"
    STALE_LEASE_RENEWED = "STALE_LEASE_RENEWED"
    STALE_AUTHORITY_ISSUANCE = "STALE_AUTHORITY_ISSUANCE"
    POLICY_PATH_BINDING_MISSING = "POLICY_PATH_BINDING_MISSING"
    POLICY_CROSS_NAMESPACE_LEAK = "POLICY_CROSS_NAMESPACE_LEAK"
    UNCONFIRMED_REVOCATION_NOT_ISOLATED = "UNCONFIRMED_REVOCATION_NOT_ISOLATED"
    RECOVERY_TIMEOUT = "RECOVERY_TIMEOUT"
    MEMORY_LIMIT_NOT_ENFORCED = "MEMORY_LIMIT_NOT_ENFORCED"
    UNAFFECTED_NAMESPACE_FAILURE = "UNAFFECTED_NAMESPACE_FAILURE"
    DURABLE_CONFIRMED_REVOCATION_LOST = "DURABLE_CONFIRMED_REVOCATION_LOST"


def jsonable(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [jsonable(item) for item in value]
    return value


def checksum_payload(payload: dict[str, Any]) -> str:
    canonical = repr(sorted((key, jsonable(value)) for key, value in payload.items()))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


@dataclass
class Namespace:
    namespace_id: str
    name: str
    database_backend: str
    status: NamespaceStatus = NamespaceStatus.ACTIVE
    created_at_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Namespace":
        return cls(
            namespace_id=data["namespace_id"],
            name=data["name"],
            database_backend=data["database_backend"],
            status=NamespaceStatus(data.get("status", NamespaceStatus.ACTIVE.value)),
            created_at_ms=int(data.get("created_at_ms", 0)),
        )


@dataclass
class PathPolicyVersion:
    policy_key: str
    namespace_id: str
    mount_path: str
    role_name: str
    version: int
    path: str
    checksum: str
    allowed_operations: tuple[str, ...]
    username_template: str
    lease_ttl_ms: int
    max_lease_ttl_ms: int
    created_at_ms: int
    status: PolicyStatus = PolicyStatus.ACTIVE

    def allows(self, operation: PolicyOperation | str) -> bool:
        name = operation.value if isinstance(operation, PolicyOperation) else str(operation)
        return name in self.allowed_operations

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PathPolicyVersion":
        return cls(
            policy_key=data["policy_key"],
            namespace_id=data["namespace_id"],
            mount_path=data["mount_path"],
            role_name=data["role_name"],
            version=int(data["version"]),
            path=data["path"],
            checksum=data["checksum"],
            allowed_operations=tuple(data.get("allowed_operations", ())),
            username_template=data["username_template"],
            lease_ttl_ms=int(data["lease_ttl_ms"]),
            max_lease_ttl_ms=int(data["max_lease_ttl_ms"]),
            created_at_ms=int(data["created_at_ms"]),
            status=PolicyStatus(data.get("status", PolicyStatus.ACTIVE.value)),
        )


@dataclass
class PathPolicyState:
    policy_key: str
    namespace_id: str
    mount_path: str
    role_name: str
    current_version: int
    versions: list[PathPolicyVersion] = field(default_factory=list)

    @property
    def current(self) -> PathPolicyVersion:
        return self.versions[-1]

    def version(self, version: int) -> PathPolicyVersion | None:
        for item in self.versions:
            if item.version == version:
                return item
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_key": self.policy_key,
            "namespace_id": self.namespace_id,
            "mount_path": self.mount_path,
            "role_name": self.role_name,
            "current_version": self.current_version,
            "versions": [item.to_dict() for item in self.versions],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PathPolicyState":
        return cls(
            policy_key=data["policy_key"],
            namespace_id=data["namespace_id"],
            mount_path=data["mount_path"],
            role_name=data["role_name"],
            current_version=int(data["current_version"]),
            versions=[PathPolicyVersion.from_dict(item) for item in data.get("versions", [])],
        )


@dataclass
class AccountGeneration:
    account_generation_id: str
    namespace_id: str
    role_key: str
    username: str
    generation: int
    password: str
    backend_id: str
    state: AccountState = AccountState.ACTIVE
    created_at_ms: int = 0
    revoked_at_ms: int | None = None
    revoke_operation_id: str | None = None
    isolation_token: str | None = None
    last_ack: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AccountGeneration":
        return cls(
            account_generation_id=data["account_generation_id"],
            namespace_id=data["namespace_id"],
            role_key=data["role_key"],
            username=data["username"],
            generation=int(data["generation"]),
            password=data["password"],
            backend_id=data["backend_id"],
            state=AccountState(data.get("state", AccountState.ACTIVE.value)),
            created_at_ms=int(data.get("created_at_ms", 0)),
            revoked_at_ms=data.get("revoked_at_ms"),
            revoke_operation_id=data.get("revoke_operation_id"),
            isolation_token=data.get("isolation_token"),
            last_ack=data.get("last_ack"),
        )


@dataclass
class Lease:
    lease_id: str
    namespace_id: str
    role_key: str
    mount_path: str
    role_name: str
    policy_version: int
    policy_checksum: str
    credential_id: str
    account_generation_id: str
    request_id: str
    issued_at_ms: int
    expires_at_ms: int
    max_expires_at_ms: int
    ttl_ms: int
    renew_count: int = 0
    state: SecretState = SecretState.ACTIVE
    lease_epoch: int = 1
    last_renewed_at_ms: int | None = None
    revocation_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Lease":
        return cls(
            lease_id=data["lease_id"],
            namespace_id=data["namespace_id"],
            role_key=data["role_key"],
            mount_path=data["mount_path"],
            role_name=data["role_name"],
            policy_version=int(data["policy_version"]),
            policy_checksum=data["policy_checksum"],
            credential_id=data["credential_id"],
            account_generation_id=data["account_generation_id"],
            request_id=data.get("request_id", ""),
            issued_at_ms=int(data["issued_at_ms"]),
            expires_at_ms=int(data["expires_at_ms"]),
            max_expires_at_ms=int(data["max_expires_at_ms"]),
            ttl_ms=int(data["ttl_ms"]),
            renew_count=int(data.get("renew_count", 0)),
            state=SecretState(data.get("state", SecretState.ACTIVE.value)),
            lease_epoch=int(data.get("lease_epoch", 1)),
            last_renewed_at_ms=data.get("last_renewed_at_ms"),
            revocation_id=data.get("revocation_id"),
        )


@dataclass
class Credential:
    credential_id: str
    lease_id: str
    namespace_id: str
    role_key: str
    account_generation_id: str
    username: str
    password: str
    request_id: str
    issued_at_ms: int
    expires_at_ms: int
    state: SecretState = SecretState.ACTIVE
    credential_generation: int = 1

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Credential":
        return cls(
            credential_id=data["credential_id"],
            lease_id=data["lease_id"],
            namespace_id=data["namespace_id"],
            role_key=data["role_key"],
            account_generation_id=data["account_generation_id"],
            username=data["username"],
            password=data["password"],
            request_id=data.get("request_id", ""),
            issued_at_ms=int(data["issued_at_ms"]),
            expires_at_ms=int(data["expires_at_ms"]),
            state=SecretState(data.get("state", SecretState.ACTIVE.value)),
            credential_generation=int(data.get("credential_generation", 1)),
        )


@dataclass
class RevocationRecord:
    revocation_id: str
    idempotency_key: str
    lease_id: str
    credential_id: str
    account_generation_id: str
    namespace_id: str
    role_key: str
    fence_token: str
    status: RevocationStatus = RevocationStatus.PENDING
    attempts: int = 0
    created_at_ms: int = 0
    updated_at_ms: int = 0
    next_retry_at_ms: int | None = None
    deadline_at_ms: int = 0
    last_error_code: str | None = None
    last_error_message: str | None = None
    last_ack: str | None = None
    confirmed_at_ms: int | None = None
    quarantine_confirmed: bool = False
    isolation_reported: bool = False

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RevocationRecord":
        return cls(
            revocation_id=data["revocation_id"],
            idempotency_key=data["idempotency_key"],
            lease_id=data["lease_id"],
            credential_id=data["credential_id"],
            account_generation_id=data["account_generation_id"],
            namespace_id=data["namespace_id"],
            role_key=data["role_key"],
            fence_token=data["fence_token"],
            status=RevocationStatus(data.get("status", RevocationStatus.PENDING.value)),
            attempts=int(data.get("attempts", 0)),
            created_at_ms=int(data.get("created_at_ms", 0)),
            updated_at_ms=int(data.get("updated_at_ms", 0)),
            next_retry_at_ms=data.get("next_retry_at_ms"),
            deadline_at_ms=int(data.get("deadline_at_ms", 0)),
            last_error_code=data.get("last_error_code"),
            last_error_message=data.get("last_error_message"),
            last_ack=data.get("last_ack"),
            confirmed_at_ms=data.get("confirmed_at_ms"),
            quarantine_confirmed=bool(data.get("quarantine_confirmed", False)),
            isolation_reported=bool(data.get("isolation_reported", False)),
        )


@dataclass
class IdempotencyRecord:
    key: str
    operation: str
    request_id: str
    status: str
    created_at_ms: int
    result: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IdempotencyRecord":
        return cls(
            key=data["key"],
            operation=data["operation"],
            request_id=data.get("request_id", ""),
            status=data["status"],
            created_at_ms=int(data["created_at_ms"]),
            result=data.get("result", {}),
        )


@dataclass
class AuditEvent:
    sequence: int
    at_ms: int
    event_type: str
    severity: str
    namespace_id: str | None = None
    lease_id: str | None = None
    credential_id: str | None = None
    revocation_id: str | None = None
    code: str | None = None
    message: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))


@dataclass
class RevocationOutcome:
    revocation_id: str
    status: RevocationStatus
    confirmed: bool
    quarantined: bool
    attempts: int
    message: str
    record: RevocationRecord

    def to_dict(self) -> dict[str, Any]:
        return {
            "revocation_id": self.revocation_id,
            "status": self.status.value,
            "confirmed": self.confirmed,
            "quarantined": self.quarantined,
            "attempts": self.attempts,
            "message": self.message,
            "record": self.record.to_dict(),
        }


@dataclass
class LoginResult:
    ok: bool
    code: str
    namespace_id: str
    username: str
    credential_id: str | None = None
    lease_id: str | None = None
    account_generation_id: str | None = None
    connection_id: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))


@dataclass
class CheckResult:
    name: str
    passed: bool
    code: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return jsonable(asdict(self))


@dataclass
class CampaignResult:
    campaign_id: str
    seed: int
    passed: bool
    recovery_ms: int
    checks: list[CheckResult] = field(default_factory=list)
    violations: list[str] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    memory: dict[str, Any] = field(default_factory=dict)
    reports: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "seed": self.seed,
            "passed": self.passed,
            "recovery_ms": self.recovery_ms,
            "checks": [item.to_dict() for item in self.checks],
            "violations": self.violations,
            "timeline": self.timeline,
            "metrics": self.metrics,
            "memory": self.memory,
            "reports": self.reports,
        }
