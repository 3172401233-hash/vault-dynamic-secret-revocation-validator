from __future__ import annotations

import random
import uuid
from dataclasses import dataclass
from typing import Any

from .bounded import BoundedEventLog, BoundedMap, ResourceLimits
from .database import DatabaseBackend, DatabaseCluster
from .errors import (
    DatabaseRevocationFailed,
    DatabaseRevocationUncertain,
    DatabaseUnavailableError,
    PolicyDeniedError,
    VaultProtocolError,
)
from .journal import Journal, MemoryJournal
from .models import (
    AccountGeneration,
    AccountState,
    AuditEvent,
    Credential,
    IdempotencyRecord,
    Lease,
    Namespace,
    NamespaceStatus,
    PathPolicyState,
    PathPolicyVersion,
    PolicyOperation,
    PolicyStatus,
    RevocationOutcome,
    RevocationRecord,
    RevocationStatus,
    SecretState,
)


@dataclass
class IssueResult:
    request_id: str
    reused: bool
    namespace_id: str
    role_key: str
    policy_version: int
    credential: Credential
    lease: Lease
    account: AccountGeneration


@dataclass
class RenewalResult:
    lease: Lease
    reused: bool
    expires_at_ms: int
    renew_count: int


@dataclass
class ReconcileReport:
    at_ms: int
    processed: list[str]
    confirmed: list[str]
    unconfirmed: list[str]
    skipped: list[str]
    outcomes: list[RevocationOutcome]


@dataclass
class RecoveryReport:
    engine_id: str
    storage_epoch: int
    recovered_at_ms: int
    replayed_events: int
    pending_revocations: list[str]
    unconfirmed_revocations: list[str]


class HardenedVaultEngine:
    def __init__(
        self,
        *,
        limits: ResourceLimits | None = None,
        journal: Journal | None = None,
        cluster: DatabaseCluster | None = None,
        clock_ms: int = 0,
        engine_id: str | None = None,
    ):
        self.limits = limits or ResourceLimits()
        self.journal = journal if journal is not None else MemoryJournal()
        self.cluster = cluster or DatabaseCluster()
        self.now_ms = clock_ms
        self.engine_id = engine_id or f"hardened-{uuid.uuid4().hex[:10]}"
        self.storage_epoch = 1
        self._audit_sequence = 0
        self.metrics: dict[str, int] = {}
        self.unconfirmed_reports: list[dict[str, Any]] = []

        self._stores: dict[str, BoundedMap] = {
            "namespaces": BoundedMap("namespaces", self.limits.max_namespaces, self.limits.max_store_bytes),
            "policies": BoundedMap("path-policy-state", self.limits.max_policy_paths, self.limits.max_store_bytes),
            "accounts": BoundedMap("database-account-generations", self.limits.max_account_generations, self.limits.max_store_bytes),
            "credentials": BoundedMap("dynamic-credentials", self.limits.max_credentials, self.limits.max_store_bytes),
            "leases": BoundedMap("secret-leases", self.limits.max_leases, self.limits.max_store_bytes),
            "revocations": BoundedMap("revocation-records", self.limits.max_revocations, self.limits.max_store_bytes),
            "idempotency": BoundedMap("idempotency-keys", self.limits.max_idempotency_keys, self.limits.max_store_bytes),
        }
        self.audit_log = BoundedEventLog("audit-events", self.limits.max_audit_events)
        self._record_classes = {
            "namespaces": Namespace,
            "policies": PathPolicyState,
            "accounts": AccountGeneration,
            "credentials": Credential,
            "leases": Lease,
            "revocations": RevocationRecord,
            "idempotency": IdempotencyRecord,
        }
        self._replay()

    @property
    def namespaces(self) -> BoundedMap:
        return self._stores["namespaces"]

    @property
    def policies(self) -> BoundedMap:
        return self._stores["policies"]

    @property
    def accounts(self) -> BoundedMap:
        return self._stores["accounts"]

    @property
    def credentials(self) -> BoundedMap:
        return self._stores["credentials"]

    @property
    def leases(self) -> BoundedMap:
        return self._stores["leases"]

    @property
    def revocations(self) -> BoundedMap:
        return self._stores["revocations"]

    @property
    def idempotency(self) -> BoundedMap:
        return self._stores["idempotency"]

    def tick(self, delta_ms: int) -> int:
        self.now_ms += int(delta_ms)
        return self.now_ms

    def current_time(self, now_ms: int | None = None) -> int:
        if now_ms is None:
            return self.now_ms
        self.now_ms = int(now_ms)
        return self.now_ms

    def _inc(self, name: str, amount: int = 1) -> None:
        self.metrics[name] = self.metrics.get(name, 0) + amount

    def audit(
        self,
        event_type: str,
        message: str,
        *,
        severity: str = "info",
        namespace_id: str | None = None,
        lease_id: str | None = None,
        credential_id: str | None = None,
        revocation_id: str | None = None,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        self._audit_sequence += 1
        event = AuditEvent(
            sequence=self._audit_sequence,
            at_ms=self.now_ms,
            event_type=event_type,
            severity=severity,
            namespace_id=namespace_id,
            lease_id=lease_id,
            credential_id=credential_id,
            revocation_id=revocation_id,
            code=code,
            message=message,
            details=details or {},
        )
        self.audit_log.add(event)
        self._inc(f"audit_{event_type}")
        return event

    @staticmethod
    def role_key(namespace_id: str, mount_path: str, role_name: str) -> str:
        return f"{namespace_id}|{mount_path}|{role_name}"

    @staticmethod
    def slug(value: str) -> str:
        return value.replace("-", "_").replace("/", "_").replace(" ", "_").lower()

    def _persist_batch(self, changes: list[tuple[str, str, Any]]) -> None:
        for store_name, key, value in changes:
            self._stores[store_name].check_put(key, value)
        payload = {
            "changes": [
                {"store": store_name, "key": key, "record": value.to_dict()}
                for store_name, key, value in changes
            ]
        }
        self.journal.commit("STATE_BATCH", payload, at_ms=self.now_ms)
        for store_name, key, value in changes:
            self._stores[store_name].put(key, value)

    def _persist(self, store_name: str, key: str, value: Any) -> None:
        self._persist_batch([(store_name, key, value)])

    def _apply_record(self, store_name: str, key: str, record: dict[str, Any]) -> None:
        model_class = self._record_classes[store_name]
        value = model_class.from_dict(record)
        self._stores[store_name].put(key, value)
        if store_name == "namespaces":
            namespace = value
            self.cluster.register(namespace.namespace_id, namespace.database_backend)

    def _replay(self) -> None:
        for event in self.journal.events():
            if event.event_type != "STATE_BATCH":
                continue
            for change in event.payload.get("changes", []):
                self._apply_record(change["store"], change["key"], change["record"])
        self.unconfirmed_reports = [
            record.to_dict()
            for record in self.revocations.values()
            if record.status == RevocationStatus.UNCONFIRMED
        ]

    def register_namespace(
        self,
        namespace_id: str,
        name: str | None = None,
        *,
        database_backend: str | None = None,
        status: NamespaceStatus = NamespaceStatus.ACTIVE,
        now_ms: int | None = None,
    ) -> Namespace:
        now = self.current_time(now_ms)
        existing = self.namespaces.get(namespace_id)
        if existing is not None:
            return existing
        backend_id = database_backend or namespace_id
        namespace = Namespace(
            namespace_id=namespace_id,
            name=name or namespace_id,
            database_backend=backend_id,
            status=status,
            created_at_ms=now,
        )
        self.cluster.register(namespace_id, backend_id)
        self._persist("namespaces", namespace.namespace_id, namespace)
        self.audit("NAMESPACE_REGISTERED", f"namespace {namespace_id} registered", namespace_id=namespace_id)
        return namespace

    def publish_policy(
        self,
        namespace_id: str,
        role_name: str,
        *,
        mount_path: str = "database",
        allowed_operations: tuple[str, ...] = (
            PolicyOperation.ISSUE.value,
            PolicyOperation.RENEW.value,
            PolicyOperation.REVOKE.value,
            PolicyOperation.LOGIN.value,
        ),
        username_template: str = "vault_{namespace}_{role}_{seq:06d}",
        lease_ttl_ms: int = 3_600_000,
        max_lease_ttl_ms: int = 14_400_000,
        now_ms: int | None = None,
        fence_previous: bool = False,
    ) -> PathPolicyVersion:
        now = self.current_time(now_ms)
        namespace = self.namespaces.get(namespace_id)
        if namespace is None:
            raise VaultProtocolError(f"unknown namespace {namespace_id}", code="NAMESPACE_NOT_FOUND")
        key = self.role_key(namespace_id, mount_path, role_name)
        path = f"{mount_path.rstrip('/')}/roles/{role_name}"
        state = self.policies.get(key)
        version_number = state.current_version + 1 if state else 1
        previous_versions = list(state.versions) if state else []
        previous_status = PolicyStatus.FENCED if fence_previous else PolicyStatus.SUPERSEDED
        for previous in previous_versions:
            previous.status = previous_status
        checksum = self._policy_checksum(
            key,
            path,
            version_number,
            allowed_operations,
            username_template,
            lease_ttl_ms,
            max_lease_ttl_ms,
        )
        version = PathPolicyVersion(
            policy_key=key,
            namespace_id=namespace_id,
            mount_path=mount_path,
            role_name=role_name,
            version=version_number,
            path=path,
            checksum=checksum,
            allowed_operations=tuple(allowed_operations),
            username_template=username_template,
            lease_ttl_ms=lease_ttl_ms,
            max_lease_ttl_ms=max_lease_ttl_ms,
            created_at_ms=now,
            status=PolicyStatus.ACTIVE,
        )
        versions = previous_versions + [version]
        if len(versions) > self.limits.max_policy_versions_per_path:
            versions = versions[-self.limits.max_policy_versions_per_path :]
        new_state = PathPolicyState(
            policy_key=key,
            namespace_id=namespace_id,
            mount_path=mount_path,
            role_name=role_name,
            current_version=version_number,
            versions=versions,
        )
        self._persist("policies", key, new_state)
        self.audit(
            "PATH_POLICY_PUBLISHED",
            f"{path} policy generation {version_number} published",
            namespace_id=namespace_id,
            code="POLICY_GENERATION_ROTATED",
            details={"policy_key": key, "version": version_number, "checksum": checksum},
        )
        return version

    @staticmethod
    def _policy_checksum(
        key: str,
        path: str,
        version: int,
        allowed_operations: tuple[str, ...],
        username_template: str,
        lease_ttl_ms: int,
        max_lease_ttl_ms: int,
    ) -> str:
        import hashlib

        payload = {
            "key": key,
            "path": path,
            "version": version,
            "operations": sorted(allowed_operations),
            "template": username_template,
            "ttl": lease_ttl_ms,
            "max_ttl": max_lease_ttl_ms,
        }
        canonical = repr(sorted(payload.items()))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

    def _next_sequence(self, role_key: str) -> int:
        return sum(1 for credential in self.credentials.values() if credential.role_key == role_key) + 1

    def _render_username(self, policy: PathPolicyVersion, namespace_id: str, role_name: str, sequence: int) -> str:
        rendered = policy.username_template.format(
            namespace=self.slug(namespace_id),
            role=self.slug(role_name),
            seq=sequence,
        )
        return rendered

    def issue(
        self,
        *,
        namespace_id: str,
        role_name: str,
        mount_path: str = "database",
        request_id: str | None = None,
        now_ms: int | None = None,
    ) -> IssueResult:
        now = self.current_time(now_ms)
        request_id = request_id or f"issue-{uuid.uuid4().hex[:12]}"
        idempotency_key = f"issue:{namespace_id}:{mount_path}:{role_name}:{request_id}"
        cached = self.idempotency.get(idempotency_key)
        if cached is not None and cached.operation == "issue":
            self._inc("issue_idempotent_replays")
            self.audit(
                "ISSUE_IDEMPOTENT_REPLAY",
                f"replayed issuance request {request_id}",
                namespace_id=namespace_id,
                code="IDEMPOTENT_RETRY",
            )
            return self._issue_result_from_idempotency(cached, reused=True)

        namespace = self.namespaces.get(namespace_id)
        if namespace is None:
            raise VaultProtocolError(f"unknown namespace {namespace_id}", code="NAMESPACE_NOT_FOUND")
        if namespace.status != NamespaceStatus.ACTIVE:
            raise VaultProtocolError(f"namespace {namespace_id} is disabled", code="NAMESPACE_DISABLED")
        role_key = self.role_key(namespace_id, mount_path, role_name)
        policy_state = self.policies.get(role_key)
        if policy_state is None:
            raise VaultProtocolError(f"role policy {role_key} not found", code="ROLE_POLICY_NOT_FOUND")
        policy = policy_state.current
        if not policy.allows(PolicyOperation.ISSUE):
            raise PolicyDeniedError(f"policy {policy.path} does not allow issue")

        sequence = self._next_sequence(role_key)
        namespace_slug = self.slug(namespace_id)
        role_slug = self.slug(role_name)
        username = self._render_username(policy, namespace_id, role_name, sequence)
        account_generation_id = f"acctgen-{namespace_slug}-{role_slug}-{sequence:06d}"
        credential_id = f"cred-{namespace_slug}-{role_slug}-{sequence:06d}"
        lease_id = f"lease-{namespace_slug}-{role_slug}-{sequence:06d}"
        password_rng = random.Random(f"vault-dynamic:{role_key}:{sequence}")
        password = "pw_" + password_rng.getrandbits(96).to_bytes(12, "big").hex()

        expires_at = now + policy.lease_ttl_ms
        max_expires_at = now + policy.max_lease_ttl_ms
        account = AccountGeneration(
            account_generation_id=account_generation_id,
            namespace_id=namespace_id,
            role_key=role_key,
            username=username,
            generation=sequence,
            password=password,
            backend_id=namespace.database_backend,
            state=AccountState.ACTIVE,
            created_at_ms=now,
        )
        credential = Credential(
            credential_id=credential_id,
            lease_id=lease_id,
            namespace_id=namespace_id,
            role_key=role_key,
            account_generation_id=account_generation_id,
            username=username,
            password=password,
            request_id=request_id,
            issued_at_ms=now,
            expires_at_ms=expires_at,
            state=SecretState.ACTIVE,
        )
        lease = Lease(
            lease_id=lease_id,
            namespace_id=namespace_id,
            role_key=role_key,
            mount_path=mount_path,
            role_name=role_name,
            policy_version=policy.version,
            policy_checksum=policy.checksum,
            credential_id=credential_id,
            account_generation_id=account_generation_id,
            request_id=request_id,
            issued_at_ms=now,
            expires_at_ms=expires_at,
            max_expires_at_ms=max_expires_at,
            ttl_ms=policy.lease_ttl_ms,
            state=SecretState.ACTIVE,
        )
        idempotency_record = IdempotencyRecord(
            key=idempotency_key,
            operation="issue",
            request_id=request_id,
            status="completed",
            created_at_ms=now,
            result={
                "credential_id": credential_id,
                "lease_id": lease_id,
                "account_generation_id": account_generation_id,
            },
        )

        backend = self.cluster.backend_for(namespace_id, namespace.database_backend)
        backend.create_account(account, now)
        self._persist_batch(
            [
                ("accounts", account_generation_id, account),
                ("credentials", credential_id, credential),
                ("leases", lease_id, lease),
                ("idempotency", idempotency_key, idempotency_record),
            ]
        )
        self._inc("issues")
        self.audit(
            "CREDENTIAL_ISSUED",
            f"issued {credential_id} for {role_key}",
            namespace_id=namespace_id,
            lease_id=lease_id,
            credential_id=credential_id,
            code="DYNAMIC_CREDENTIAL_ISSUED",
            details={
                "username": username,
                "policy_version": policy.version,
                "account_generation_id": account_generation_id,
                "request_id": request_id,
            },
        )
        return IssueResult(
            request_id=request_id,
            reused=False,
            namespace_id=namespace_id,
            role_key=role_key,
            policy_version=policy.version,
            credential=credential,
            lease=lease,
            account=account,
        )

    def _issue_result_from_idempotency(self, record: IdempotencyRecord, *, reused: bool) -> IssueResult:
        credential = self.credentials[record.result["credential_id"]]
        lease = self.leases[record.result["lease_id"]]
        account = self.accounts[record.result["account_generation_id"]]
        policy_state = self.policies[lease.role_key]
        policy = policy_state.version(lease.policy_version) or policy_state.current
        return IssueResult(
            request_id=credential.request_id,
            reused=reused,
            namespace_id=credential.namespace_id,
            role_key=credential.role_key,
            policy_version=policy.version,
            credential=credential,
            lease=lease,
            account=account,
        )

    def renew_lease(
        self,
        lease_id: str,
        *,
        request_id: str | None = None,
        now_ms: int | None = None,
    ) -> RenewalResult:
        now = self.current_time(now_ms)
        lease = self.leases.get(lease_id)
        if lease is None:
            raise VaultProtocolError(f"lease {lease_id} not found", code="LEASE_NOT_FOUND")
        credential = self.credentials.get(lease.credential_id)
        account = self.accounts.get(lease.account_generation_id)
        self._assert_live_binding(lease, credential, account)

        idempotency_key = f"renew:{lease_id}:{request_id}" if request_id else None
        if idempotency_key is not None:
            cached = self.idempotency.get(idempotency_key)
            if cached is not None and cached.operation == "renew":
                self._inc("renew_idempotent_replays")
                self.audit(
                    "LEASE_RENEW_IDEMPOTENT_REPLAY",
                    f"replayed renewal request {request_id}",
                    namespace_id=lease.namespace_id,
                    lease_id=lease_id,
                    code="IDEMPOTENT_RETRY",
                )
                return RenewalResult(lease=lease, reused=True, expires_at_ms=lease.expires_at_ms, renew_count=lease.renew_count)

        policy_state = self.policies.get(lease.role_key)
        policy = policy_state.version(lease.policy_version) if policy_state else None
        if policy is None:
            raise VaultProtocolError(f"bound policy {lease.policy_version} missing", code="POLICY_BINDING_MISSING")
        if policy.status == PolicyStatus.FENCED:
            raise VaultProtocolError("bound path policy generation is fenced", code="PATH_POLICY_FENCED")
        if not policy.allows(PolicyOperation.RENEW):
            raise PolicyDeniedError(f"policy {policy.path} does not allow renew")
        if now >= lease.expires_at_ms:
            lease.state = SecretState.EXPIRED
            credential.state = SecretState.EXPIRED
            self._persist_batch(
                [("leases", lease.lease_id, lease), ("credentials", credential.credential_id, credential)]
            )
            raise VaultProtocolError("lease expired", code="LEASE_EXPIRED")

        new_expires_at = min(now + policy.lease_ttl_ms, lease.max_expires_at_ms)
        lease.renew_count += 1
        lease.last_renewed_at_ms = now
        lease.expires_at_ms = new_expires_at
        changes = [("leases", lease.lease_id, lease)]
        if idempotency_key is not None:
            record = IdempotencyRecord(
                key=idempotency_key,
                operation="renew",
                request_id=request_id or "",
                status="completed",
                created_at_ms=now,
                result={"lease_id": lease_id, "expires_at_ms": new_expires_at, "renew_count": lease.renew_count},
            )
            changes.append(("idempotency", idempotency_key, record))
        self._persist_batch(changes)
        self._inc("lease_renewals")
        self.audit(
            "LEASE_RENEWED",
            f"lease {lease_id} renewed to {new_expires_at}",
            namespace_id=lease.namespace_id,
            lease_id=lease_id,
            credential_id=credential.credential_id,
            code="LEASE_RENEWED",
            details={"renew_count": lease.renew_count, "expires_at_ms": new_expires_at},
        )
        return RenewalResult(lease=lease, reused=False, expires_at_ms=new_expires_at, renew_count=lease.renew_count)

    def read_credential(
        self,
        *,
        credential_id: str | None = None,
        lease_id: str | None = None,
        namespace_id: str | None = None,
        now_ms: int | None = None,
    ) -> Credential:
        now = self.current_time(now_ms)
        if credential_id is not None:
            credential = self.credentials.get(credential_id)
        elif lease_id is not None:
            lease = self.leases.get(lease_id)
            credential = self.credentials.get(lease.credential_id) if lease else None
        else:
            raise VaultProtocolError("credential_id or lease_id is required", code="INVALID_REQUEST")
        if credential is None:
            raise VaultProtocolError("credential not found", code="CREDENTIAL_NOT_FOUND")
        if namespace_id is not None and credential.namespace_id != namespace_id:
            raise VaultProtocolError("credential belongs to another namespace", code="NAMESPACE_BINDING_MISMATCH")
        lease = self.leases.get(credential.lease_id)
        account = self.accounts.get(credential.account_generation_id)
        self._assert_live_binding(lease, credential, account)
        if now >= credential.expires_at_ms:
            credential.state = SecretState.EXPIRED
            if lease is not None:
                lease.state = SecretState.EXPIRED
            self._persist_batch(
                [
                    ("credentials", credential.credential_id, credential),
                    ("leases", lease.lease_id, lease),
                ]
            )
            raise VaultProtocolError("credential expired", code="LEASE_EXPIRED")
        self.audit(
            "CREDENTIAL_READ",
            f"credential {credential.credential_id} read",
            namespace_id=credential.namespace_id,
            lease_id=credential.lease_id,
            credential_id=credential.credential_id,
            code="CREDENTIAL_READ_OK",
        )
        return credential

    def _assert_live_binding(
        self,
        lease: Lease | None,
        credential: Credential | None,
        account: AccountGeneration | None,
    ) -> None:
        if lease is None or credential is None or account is None:
            raise VaultProtocolError("credential binding component missing", code="BINDING_INCOMPLETE")
        if lease.credential_id != credential.credential_id or credential.lease_id != lease.lease_id:
            raise VaultProtocolError("lease/credential binding mismatch", code="UNIQUE_BINDING_MISMATCH")
        if lease.account_generation_id != credential.account_generation_id or credential.account_generation_id != account.account_generation_id:
            raise VaultProtocolError("account generation binding mismatch", code="UNIQUE_BINDING_MISMATCH")
        if lease.namespace_id != credential.namespace_id or lease.namespace_id != account.namespace_id:
            raise VaultProtocolError("namespace binding mismatch", code="NAMESPACE_BINDING_MISMATCH")
        if lease.role_key != credential.role_key or lease.role_key != account.role_key:
            raise VaultProtocolError("role binding mismatch", code="ROLE_BINDING_MISMATCH")
        if lease.state == SecretState.REVOKED or credential.state == SecretState.REVOKED:
            raise VaultProtocolError("credential has been revoked", code="CREDENTIAL_REVOKED")
        if lease.state == SecretState.QUARANTINED or credential.state == SecretState.QUARANTINED:
            raise VaultProtocolError("credential is quarantined pending revocation confirmation", code="CREDENTIAL_QUARANTINED")
        if lease.state == SecretState.REVOKING or credential.state == SecretState.REVOKING:
            raise VaultProtocolError("revocation is in progress", code="REVOCATION_IN_PROGRESS")
        if lease.state == SecretState.EXPIRED or credential.state == SecretState.EXPIRED:
            raise VaultProtocolError("credential lease expired", code="LEASE_EXPIRED")
        if lease.state == SecretState.FENCED or credential.state == SecretState.FENCED:
            raise VaultProtocolError("credential lease is fenced", code="LEASE_FENCED")
        if account.state == AccountState.REVOKED:
            raise VaultProtocolError("database account generation revoked", code="ACCOUNT_REVOKED")
        if account.state == AccountState.QUARANTINED:
            raise VaultProtocolError("database account is isolated", code="ACCOUNT_QUARANTINED")
        if account.state == AccountState.UNKNOWN:
            raise VaultProtocolError("database account state is unconfirmed", code="ACCOUNT_STATE_UNKNOWN")
        if account.state == AccountState.REVOKE_PENDING:
            raise VaultProtocolError("database account revocation pending", code="REVOCATION_IN_PROGRESS")

    def login(
        self,
        *,
        namespace_id: str,
        username: str,
        password: str,
        credential_id: str | None = None,
        now_ms: int | None = None,
    ) -> Any:
        now = self.current_time(now_ms)
        credential = self._find_credential(namespace_id, username, credential_id)
        if credential is None:
            self._inc("login_denied")
            self.audit(
                "DATABASE_LOGIN_DENIED",
                f"unknown credential {namespace_id}/{username}",
                severity="warning",
                namespace_id=namespace_id,
                code="CREDENTIAL_NOT_FOUND",
            )
            from .models import LoginResult

            return LoginResult(False, "CREDENTIAL_NOT_FOUND", namespace_id, username, detail="credential not bound to namespace")
        lease = self.leases.get(credential.lease_id)
        account = self.accounts.get(credential.account_generation_id)
        try:
            self._assert_live_binding(lease, credential, account)
        except VaultProtocolError as exc:
            self._inc("login_denied")
            self.audit(
                "DATABASE_LOGIN_DENIED",
                str(exc),
                severity="critical" if exc.code in {"CREDENTIAL_REVOKED", "ACCOUNT_REVOKED"} else "warning",
                namespace_id=namespace_id,
                lease_id=credential.lease_id,
                credential_id=credential.credential_id,
                code=exc.code,
            )
            from .models import LoginResult

            return LoginResult(
                False,
                exc.code,
                namespace_id,
                username,
                credential_id=credential.credential_id,
                lease_id=credential.lease_id,
                account_generation_id=credential.account_generation_id,
                detail=str(exc),
            )

        namespace = self.namespaces.get(namespace_id)
        backend_id = namespace.database_backend if namespace else namespace_id
        backend = self.cluster.backend_for(namespace_id, backend_id)
        auth = backend.authenticate(namespace_id, username, password, now)
        if not auth.ok:
            self._inc("login_denied")
            self.audit(
                "DATABASE_LOGIN_DENIED",
                auth.detail,
                severity="critical" if auth.code in {"ACCOUNT_REVOKED", "ACCOUNT_QUARANTINED"} else "warning",
                namespace_id=namespace_id,
                lease_id=credential.lease_id,
                credential_id=credential.credential_id,
                code=auth.code,
            )
            from .models import LoginResult

            return LoginResult(
                False,
                auth.code,
                namespace_id,
                username,
                credential_id=credential.credential_id,
                lease_id=credential.lease_id,
                account_generation_id=credential.account_generation_id,
                detail=auth.detail,
            )
        connection_id = f"conn-{self._audit_sequence + 1:08d}"
        self._inc("login_success")
        self.audit(
            "DATABASE_LOGIN_SUCCEEDED",
            f"connection {connection_id} authenticated",
            namespace_id=namespace_id,
            lease_id=credential.lease_id,
            credential_id=credential.credential_id,
            code="LOGIN_OK",
            details={"connection_id": connection_id},
        )
        from .models import LoginResult

        return LoginResult(
            True,
            "LOGIN_OK",
            namespace_id,
            username,
            credential_id=credential.credential_id,
            lease_id=credential.lease_id,
            account_generation_id=credential.account_generation_id,
            connection_id=connection_id,
            detail=auth.detail,
        )

    def _find_credential(
        self, namespace_id: str, username: str, credential_id: str | None
    ) -> Credential | None:
        if credential_id is not None:
            credential = self.credentials.get(credential_id)
            if credential is not None and credential.namespace_id == namespace_id and credential.username == username:
                return credential
            return None
        for credential in self.credentials.values():
            if credential.namespace_id == namespace_id and credential.username == username:
                return credential
        return None

    def _revocation_for_lease(self, lease_id: str) -> RevocationRecord | None:
        lease = self.leases.get(lease_id)
        if lease is not None and lease.revocation_id:
            record = self.revocations.get(lease.revocation_id)
            if record is not None:
                return record
        for record in self.revocations.values():
            if record.lease_id == lease_id:
                return record
        return None

    def revoke_lease(self, lease_id: str, *, now_ms: int | None = None) -> RevocationOutcome:
        now = self.current_time(now_ms)
        lease = self.leases.get(lease_id)
        if lease is None:
            raise VaultProtocolError(f"lease {lease_id} not found", code="LEASE_NOT_FOUND")
        credential = self.credentials.get(lease.credential_id)
        account = self.accounts.get(lease.account_generation_id)
        if credential is None or account is None:
            raise VaultProtocolError("binding component missing", code="BINDING_INCOMPLETE")

        existing = self._revocation_for_lease(lease_id)
        if existing is not None:
            if existing.status == RevocationStatus.CONFIRMED:
                return RevocationOutcome(
                    revocation_id=existing.revocation_id,
                    status=existing.status,
                    confirmed=True,
                    quarantined=True,
                    attempts=existing.attempts,
                    message="revocation already confirmed",
                    record=existing,
                )
            if existing.status == RevocationStatus.PENDING:
                return self._process_revocation(existing, now)
            return RevocationOutcome(
                revocation_id=existing.revocation_id,
                status=existing.status,
                confirmed=False,
                quarantined=existing.quarantine_confirmed or lease.state == SecretState.QUARANTINED,
                attempts=existing.attempts,
                message="revocation remains unconfirmed and isolated",
                record=existing,
            )

        revocation_id = f"rev-{lease_id}"
        record = RevocationRecord(
            revocation_id=revocation_id,
            idempotency_key=f"revoke:{lease_id}",
            lease_id=lease_id,
            credential_id=credential.credential_id,
            account_generation_id=account.account_generation_id,
            namespace_id=lease.namespace_id,
            role_key=lease.role_key,
            fence_token=f"fence-{lease_id}-{now}",
            status=RevocationStatus.PENDING,
            attempts=0,
            created_at_ms=now,
            updated_at_ms=now,
            next_retry_at_ms=now,
            deadline_at_ms=now + self.limits.recovery_limit_ms,
        )
        lease.revocation_id = revocation_id
        lease.state = SecretState.REVOKING
        credential.state = SecretState.REVOKING
        account.state = AccountState.REVOKE_PENDING
        self._persist_batch(
            [
                ("revocations", revocation_id, record),
                ("leases", lease.lease_id, lease),
                ("credentials", credential.credential_id, credential),
                ("accounts", account.account_generation_id, account),
            ]
        )
        self._inc("revocations_started")
        self.audit(
            "REVOCATION_INTENT_DURABLE",
            f"durable revocation intent {revocation_id}",
            namespace_id=lease.namespace_id,
            lease_id=lease_id,
            credential_id=credential.credential_id,
            revocation_id=revocation_id,
            code="PENDING_REVOCATION_DURABLE",
            details={"deadline_at_ms": record.deadline_at_ms},
        )
        return self._process_revocation(record, now)

    def _backend_for_record(self, record: RevocationRecord) -> DatabaseBackend:
        namespace = self.namespaces.get(record.namespace_id)
        backend_id = namespace.database_backend if namespace else record.namespace_id
        return self.cluster.backend_for(record.namespace_id, backend_id)

    def _process_revocation(self, record: RevocationRecord, now: int) -> RevocationOutcome:
        record.attempts += 1
        record.updated_at_ms = now
        lease = self.leases[record.lease_id]
        credential = self.credentials[record.credential_id]
        account = self.accounts[record.account_generation_id]
        backend = self._backend_for_record(record)

        try:
            backend.revoke_account(record.account_generation_id, record.revocation_id, now)
        except DatabaseRevocationUncertain as exc:
            return self._handle_revocation_failure(
                record, lease, credential, account, backend, now,
                "REVOCATION_TIMEOUT", str(exc),
            )
        except (DatabaseUnavailableError, DatabaseRevocationFailed) as exc:
            code = getattr(exc, "code", "DATABASE_REVOCATION_FAILED")
            return self._handle_revocation_failure(
                record, lease, credential, account, backend, now, code, str(exc)
            )

        record.status = RevocationStatus.CONFIRMED
        record.confirmed_at_ms = now
        record.next_retry_at_ms = None
        record.last_error_code = None
        record.last_error_message = None
        record.last_ack = "DATABASE_REVOKED"
        record.quarantine_confirmed = True
        record.isolation_reported = True
        lease.state = SecretState.REVOKED
        credential.state = SecretState.REVOKED
        account.state = AccountState.REVOKED
        account.revoked_at_ms = now
        account.revoke_operation_id = record.revocation_id
        account.last_ack = "DATABASE_REVOKED"
        self._persist_batch(
            [
                ("revocations", record.revocation_id, record),
                ("leases", lease.lease_id, lease),
                ("credentials", credential.credential_id, credential),
                ("accounts", account.account_generation_id, account),
            ]
        )
        self._inc("revocations_confirmed")
        self.audit(
            "REVOCATION_CONFIRMED",
            f"revocation {record.revocation_id} confirmed by database",
            namespace_id=record.namespace_id,
            lease_id=record.lease_id,
            credential_id=record.credential_id,
            revocation_id=record.revocation_id,
            code="REVOCATION_CONFIRMED",
        )
        return RevocationOutcome(
            revocation_id=record.revocation_id,
            status=record.status,
            confirmed=True,
            quarantined=True,
            attempts=record.attempts,
            message="database account revocation confirmed and durable",
            record=record,
        )

    def _handle_revocation_failure(
        self,
        record: RevocationRecord,
        lease: Lease,
        credential: Credential,
        account: AccountGeneration,
        backend: DatabaseBackend,
        now: int,
        error_code: str,
        message: str,
    ) -> RevocationOutcome:
        record.last_error_code = error_code
        record.last_error_message = message
        delay_ms = min(100 * (2 ** min(record.attempts - 1, 3)), 800)
        record.next_retry_at_ms = now + delay_ms
        isolation_token = f"isolation-{record.revocation_id}-{record.attempts}"
        isolation_detail = ""
        try:
            backend.isolate_account(record.account_generation_id, isolation_token, now)
            record.quarantine_confirmed = True
            account.state = AccountState.QUARANTINED
            account.isolation_token = isolation_token
            account.last_ack = "ISOLATED"
            lease.state = SecretState.QUARANTINED
            credential.state = SecretState.QUARANTINED
            isolation_detail = "database account isolated"
        except (DatabaseUnavailableError, DatabaseRevocationFailed) as exc:
            record.quarantine_confirmed = False
            account.state = AccountState.UNKNOWN
            lease.state = SecretState.QUARANTINED
            credential.state = SecretState.QUARANTINED
            isolation_detail = f"isolation unconfirmed: {exc}"

        terminal_unconfirmed = now >= record.deadline_at_ms
        if terminal_unconfirmed and record.status != RevocationStatus.UNCONFIRMED:
            record.status = RevocationStatus.UNCONFIRMED
            record.next_retry_at_ms = None
            record.isolation_reported = True
            report = {
                "revocation_id": record.revocation_id,
                "lease_id": record.lease_id,
                "credential_id": record.credential_id,
                "account_generation_id": record.account_generation_id,
                "namespace_id": record.namespace_id,
                "reason": error_code,
                "message": message,
                "isolation_confirmed": record.quarantine_confirmed,
                "reported_at_ms": now,
                "state": "QUARANTINED",
            }
            self.unconfirmed_reports.append(report)
            self._inc("revocations_unconfirmed")
            self.audit(
                "UNCONFIRMED_REVOCATION_REPORTED",
                f"revocation {record.revocation_id} cannot be confirmed; connection isolated",
                severity="critical",
                namespace_id=record.namespace_id,
                lease_id=record.lease_id,
                credential_id=record.credential_id,
                revocation_id=record.revocation_id,
                code="UNCONFIRMED_REVOCATION_ISOLATED",
                details=report,
            )
        else:
            self.audit(
                "REVOCATION_RETRY_SCHEDULED",
                f"revocation {record.revocation_id} retry at {record.next_retry_at_ms}",
                severity="warning",
                namespace_id=record.namespace_id,
                lease_id=record.lease_id,
                revocation_id=record.revocation_id,
                code=error_code,
                details={"next_retry_at_ms": record.next_retry_at_ms, "isolation": isolation_detail},
            )

        self._persist_batch(
            [
                ("revocations", record.revocation_id, record),
                ("leases", lease.lease_id, lease),
                ("credentials", credential.credential_id, credential),
                ("accounts", account.account_generation_id, account),
            ]
        )
        return RevocationOutcome(
            revocation_id=record.revocation_id,
            status=record.status,
            confirmed=False,
            quarantined=lease.state == SecretState.QUARANTINED,
            attempts=record.attempts,
            message=f"{message}; {isolation_detail}",
            record=record,
        )

    def reconcile(self, now_ms: int | None = None) -> ReconcileReport:
        now = self.current_time(now_ms)
        processed: list[str] = []
        confirmed: list[str] = []
        unconfirmed: list[str] = []
        skipped: list[str] = []
        outcomes: list[RevocationOutcome] = []
        for record in list(self.revocations.values()):
            if record.status != RevocationStatus.PENDING:
                continue
            if (
                record.next_retry_at_ms is not None
                and now < record.next_retry_at_ms
                and now < record.deadline_at_ms
            ):
                skipped.append(record.revocation_id)
                continue
            outcome = self._process_revocation(record, now)
            processed.append(record.revocation_id)
            outcomes.append(outcome)
            if outcome.confirmed:
                confirmed.append(record.revocation_id)
            elif outcome.status == RevocationStatus.UNCONFIRMED:
                unconfirmed.append(record.revocation_id)
        self._inc("reconcile_calls")
        return ReconcileReport(now, processed, confirmed, unconfirmed, skipped, outcomes)

    def recover(self, now_ms: int | None = None) -> RecoveryReport:
        now = self.current_time(now_ms)
        replayed_events = len(self.journal)
        for store in self._stores.values():
            store.clear()
        self.audit_log = BoundedEventLog("audit-events", self.limits.max_audit_events)
        self.unconfirmed_reports = []
        self._replay()
        self.storage_epoch += 1
        pending: list[str] = []
        unconfirmed: list[str] = []
        for record in self.revocations.values():
            if record.status == RevocationStatus.PENDING:
                record.next_retry_at_ms = now
                pending.append(record.revocation_id)
            elif record.status == RevocationStatus.UNCONFIRMED:
                unconfirmed.append(record.revocation_id)
        self.journal.commit(
            "BACKEND_RESTART_RECOVERED",
            {"storage_epoch": self.storage_epoch, "pending": pending, "unconfirmed": unconfirmed},
            at_ms=now,
        )
        self.audit(
            "BACKEND_RECOVERED",
            f"replayed {replayed_events} journal events; pending={len(pending)}",
            severity="warning",
            code="BACKEND_RESTART_RECOVERED",
            details={"storage_epoch": self.storage_epoch, "pending": pending},
        )
        self._inc("restarts")
        return RecoveryReport(
            engine_id=self.engine_id,
            storage_epoch=self.storage_epoch,
            recovered_at_ms=now,
            replayed_events=replayed_events,
            pending_revocations=pending,
            unconfirmed_revocations=unconfirmed,
        )

    def memory_usage(self) -> dict[str, Any]:
        return {
            store_name: store.usage()
            for store_name, store in self._stores.items()
        } | {
            "audit_events": self.audit_log.usage(),
            "journal_events": len(self.journal),
            "database_accounts": sum(len(backend.accounts) for backend in self.cluster.backends.values()),
        }
