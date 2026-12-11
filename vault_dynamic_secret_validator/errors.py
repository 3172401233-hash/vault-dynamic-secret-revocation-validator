from __future__ import annotations


class VaultProtocolError(RuntimeError):
    code = "VAULT_PROTOCOL_ERROR"

    def __init__(self, message: str, code: str | None = None, details: dict | None = None):
        super().__init__(message)
        if code:
            self.code = code
        self.details = details or {}


class NamespaceMismatchError(VaultProtocolError):
    code = "NAMESPACE_BINDING_MISMATCH"


class BindingConflictError(VaultProtocolError):
    code = "UNIQUE_BINDING_CONFLICT"


class LeaseStateError(VaultProtocolError):
    code = "LEASE_STATE_INVALID"


class PolicyDeniedError(VaultProtocolError):
    code = "PATH_POLICY_DENIED"


class StorageUnavailableError(VaultProtocolError):
    code = "STORAGE_BACKEND_UNAVAILABLE"


class DatabaseUnavailableError(RuntimeError):
    code = "DATABASE_BACKEND_UNAVAILABLE"

    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        if code:
            self.code = code


class DatabaseRevocationFailed(RuntimeError):
    code = "DATABASE_REVOCATION_FAILED"

    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        if code:
            self.code = code


class DatabaseRevocationUncertain(RuntimeError):
    code = "DATABASE_REVOCATION_UNCERTAIN"

    def __init__(self, message: str, applied: bool | None = None):
        super().__init__(message)
        self.applied = applied
