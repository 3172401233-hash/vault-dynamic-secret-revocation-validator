from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .errors import (
    DatabaseRevocationFailed,
    DatabaseRevocationUncertain,
    DatabaseUnavailableError,
)
from .models import AccountGeneration, AccountState


@dataclass
class DatabaseFault:
    create_mode: str = "ok"
    revoke_mode: str = "ok"
    timeout_applied: bool = False
    isolate_mode: str = "ok"
    auth_mode: str = "ok"


@dataclass
class AuthAck:
    ok: bool
    code: str
    detail: str = ""


@dataclass
class DatabaseCall:
    operation: str
    target_id: str
    at_ms: int
    operation_id: str | None = None
    result: str = ""


class DatabaseBackend:
    def __init__(self, backend_id: str):
        self.backend_id = backend_id
        self.accounts: dict[str, AccountGeneration] = {}
        self.username_index: dict[tuple[str, str], str] = {}
        self.fault = DatabaseFault()
        self.calls: list[DatabaseCall] = []

    def create_account(self, account: AccountGeneration, now_ms: int = 0) -> AccountGeneration:
        self.calls.append(DatabaseCall("create", account.account_generation_id, now_ms))
        if self.fault.create_mode == "down":
            raise DatabaseUnavailableError(f"database backend {self.backend_id} unavailable")
        self.accounts[account.account_generation_id] = account
        self.username_index[(account.namespace_id, account.username)] = account.account_generation_id
        return account

    def revoke_account(
        self,
        account_generation_id: str,
        operation_id: str,
        now_ms: int = 0,
    ) -> None:
        account = self.accounts.get(account_generation_id)
        self.calls.append(
            DatabaseCall("revoke", account_generation_id, now_ms, operation_id, self.fault.revoke_mode)
        )
        if account is None:
            raise DatabaseRevocationFailed(
                f"account generation {account_generation_id} is absent",
                code="ACCOUNT_ABSENT",
            )
        if self.fault.revoke_mode == "down":
            raise DatabaseUnavailableError(f"database backend {self.backend_id} unavailable")
        if self.fault.revoke_mode == "error":
            raise DatabaseRevocationFailed(
                f"database revoke failed for {account.username}",
                code="DATABASE_REVOKE_FAILED",
            )
        if self.fault.revoke_mode == "timeout":
            if self.fault.timeout_applied:
                account.state = AccountState.REVOKED
                account.revoked_at_ms = now_ms
                account.revoke_operation_id = operation_id
                account.last_ack = "TIMEOUT_AFTER_APPLY"
            raise DatabaseRevocationUncertain(
                f"revoke request {operation_id} timed out",
                applied=self.fault.timeout_applied,
            )
        account.state = AccountState.REVOKED
        account.revoked_at_ms = now_ms
        account.revoke_operation_id = operation_id
        account.last_ack = "REVOKED"

    def isolate_account(
        self,
        account_generation_id: str,
        isolation_token: str,
        now_ms: int = 0,
    ) -> None:
        account = self.accounts.get(account_generation_id)
        self.calls.append(
            DatabaseCall("isolate", account_generation_id, now_ms, isolation_token, self.fault.isolate_mode)
        )
        if account is None:
            raise DatabaseRevocationFailed(
                f"account generation {account_generation_id} is absent",
                code="ACCOUNT_ABSENT",
            )
        if self.fault.isolate_mode == "down":
            raise DatabaseUnavailableError(f"database backend {self.backend_id} unavailable")
        if self.fault.isolate_mode == "error":
            raise DatabaseRevocationFailed(
                f"isolation failed for {account.username}",
                code="ISOLATION_FAILED",
            )
        account.state = AccountState.QUARANTINED
        account.isolation_token = isolation_token
        account.last_ack = "ISOLATED"

    def authenticate(
        self,
        namespace_id: str,
        username: str,
        password: str,
        now_ms: int = 0,
    ) -> AuthAck:
        if self.fault.auth_mode == "down":
            return AuthAck(False, "DATABASE_BACKEND_UNAVAILABLE", "database authentication path unavailable")
        generation_id = self.username_index.get((namespace_id, username))
        account = self.accounts.get(generation_id) if generation_id else None
        self.calls.append(DatabaseCall("login", username, now_ms, result="attempt"))
        if account is None:
            return AuthAck(False, "ACCOUNT_NOT_FOUND", f"no account {namespace_id}/{username}")
        if account.password != password:
            return AuthAck(False, "BAD_PASSWORD", "password mismatch")
        if account.state == AccountState.REVOKED:
            return AuthAck(False, "ACCOUNT_REVOKED", "database account has been revoked")
        if account.state == AccountState.QUARANTINED:
            return AuthAck(False, "ACCOUNT_QUARANTINED", "revocation is unconfirmed and account is isolated")
        if account.state == AccountState.UNKNOWN:
            return AuthAck(False, "ACCOUNT_STATE_UNKNOWN", "account state cannot be confirmed")
        if account.state != AccountState.ACTIVE:
            return AuthAck(False, account.state.value.upper(), "account is not active")
        return AuthAck(True, "LOGIN_OK", "database authentication succeeded")


class DatabaseCluster:
    def __init__(self) -> None:
        self.backends: dict[str, DatabaseBackend] = {}

    def register(self, namespace_id: str, backend_id: str | None = None) -> DatabaseBackend:
        key = backend_id or namespace_id
        if key not in self.backends:
            self.backends[key] = DatabaseBackend(key)
        return self.backends[key]

    def backend_for(self, namespace_id: str, backend_id: str | None = None) -> DatabaseBackend:
        key = backend_id or namespace_id
        if key not in self.backends:
            raise KeyError(f"database backend for namespace {namespace_id} is not registered")
        return self.backends[key]


class LegacySharedDatabase:
    def __init__(self) -> None:
        self.accounts: dict[str, dict[str, Any]] = {}
        self.login_calls: list[dict[str, Any]] = []
        self.revoke_calls: list[dict[str, Any]] = []

    def create_account(self, username: str, password: str, namespace_id: str, now_ms: int) -> dict[str, Any]:
        if username in self.accounts:
            account = self.accounts[username]
            account["namespaces"].add(namespace_id)
            account["collision_count"] += 1
            return account
        account = {
            "username": username,
            "password": password,
            "namespaces": {namespace_id},
            "collision_count": 0,
            "revoked": False,
            "created_at_ms": now_ms,
        }
        self.accounts[username] = account
        return account

    def login(self, username: str, password: str, namespace_id: str, now_ms: int) -> AuthAck:
        self.login_calls.append(
            {"username": username, "password": password, "namespace_id": namespace_id, "at_ms": now_ms}
        )
        account = self.accounts.get(username)
        if account is None:
            return AuthAck(False, "ACCOUNT_NOT_FOUND")
        if account["password"] != password:
            return AuthAck(False, "BAD_PASSWORD")
        if account["revoked"]:
            return AuthAck(False, "ACCOUNT_REVOKED")
        return AuthAck(True, "LOGIN_OK")

    def revoke(self, username: str, now_ms: int) -> None:
        self.revoke_calls.append({"username": username, "at_ms": now_ms})
        account = self.accounts.get(username)
        if account is not None:
            account["revoked"] = True
