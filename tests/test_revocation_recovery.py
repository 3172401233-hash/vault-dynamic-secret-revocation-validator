import unittest

from vault_dynamic_secret_validator import HardenedVaultEngine, ResourceLimits
from vault_dynamic_secret_validator.auditor import audit_hardened_engine
from vault_dynamic_secret_validator.errors import StorageUnavailableError, VaultProtocolError
from vault_dynamic_secret_validator.models import RevocationStatus
from vault_dynamic_secret_validator.scenario import run_file_journal_restart_verification


class RevocationRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = HardenedVaultEngine(limits=ResourceLimits())
        self.engine.register_namespace("ns-db", "Database")
        self.engine.publish_policy("ns-db", "app")
        self.issued = self.engine.issue(
            namespace_id="ns-db", role_name="app", request_id="revocation-test"
        )
        self.backend = self.engine.cluster.backend_for("ns-db")

    def test_uncertain_revocation_is_durable_isolated_and_reconciled(self) -> None:
        self.backend.fault.revoke_mode = "timeout"
        outcome = self.engine.revoke_lease(self.issued.lease.lease_id, now_ms=0)
        revocation_id = outcome.revocation_id

        self.assertFalse(outcome.confirmed)
        self.assertEqual(outcome.status, RevocationStatus.PENDING)
        self.assertTrue(outcome.quarantined)
        uncertain_login = self.engine.login(
            namespace_id="ns-db",
            username=self.issued.credential.username,
            password=self.issued.credential.password,
            now_ms=10,
        )
        self.assertEqual(uncertain_login.code, "CREDENTIAL_QUARANTINED")
        direct = self.backend.authenticate(
            "ns-db", self.issued.credential.username, self.issued.credential.password, 10
        )
        self.assertEqual(direct.code, "ACCOUNT_QUARANTINED")

        recovery = self.engine.recover(now_ms=1000)
        self.assertIn(revocation_id, recovery.pending_revocations)
        with self.assertRaises(VaultProtocolError) as stale_renew:
            self.engine.renew_lease(self.issued.lease.lease_id, now_ms=1000)
        self.assertEqual(stale_renew.exception.code, "CREDENTIAL_QUARANTINED")
        restart_login = self.engine.login(
            namespace_id="ns-db",
            username=self.issued.credential.username,
            password=self.issued.credential.password,
            now_ms=1001,
        )
        self.assertFalse(restart_login.ok)

        self.backend.fault.revoke_mode = "ok"
        report = self.engine.reconcile(now_ms=1100)
        self.assertIn(revocation_id, report.confirmed)
        idempotent = self.engine.revoke_lease(self.issued.lease.lease_id, now_ms=1101)
        self.assertTrue(idempotent.confirmed)

        with self.assertRaises(VaultProtocolError) as renew_after:
            self.engine.renew_lease(self.issued.lease.lease_id, now_ms=1102)
        self.assertEqual(renew_after.exception.code, "CREDENTIAL_REVOKED")
        login_after = self.engine.login(
            namespace_id="ns-db",
            username=self.issued.credential.username,
            password=self.issued.credential.password,
            now_ms=1103,
        )
        self.assertEqual(login_after.code, "CREDENTIAL_REVOKED")
        direct_after = self.backend.authenticate(
            "ns-db", self.issued.credential.username, self.issued.credential.password, 1103
        )
        self.assertEqual(direct_after.code, "ACCOUNT_REVOKED")

        self.engine.recover(now_ms=2000)
        second_restart_login = self.engine.login(
            namespace_id="ns-db",
            username=self.issued.credential.username,
            password=self.issued.credential.password,
            now_ms=2001,
        )
        self.assertEqual(second_restart_login.code, "CREDENTIAL_REVOKED")
        with self.assertRaises(VaultProtocolError) as read_after_revoke:
            self.engine.read_credential(
                credential_id=self.issued.credential.credential_id,
                namespace_id="ns-db",
                now_ms=2002,
            )
        self.assertEqual(read_after_revoke.exception.code, "CREDENTIAL_REVOKED")

    def test_permanent_uncertain_revocation_reports_and_keeps_isolation(self) -> None:
        self.backend.fault.revoke_mode = "down"
        self.backend.fault.isolate_mode = "down"
        self.backend.fault.auth_mode = "down"
        outcome = self.engine.revoke_lease(self.issued.lease.lease_id, now_ms=0)
        revocation_id = outcome.revocation_id

        for timestamp in range(100, 3001, 100):
            self.engine.reconcile(now_ms=timestamp)

        record = self.engine.revocations[revocation_id]
        self.assertEqual(record.status, RevocationStatus.UNCONFIRMED)
        self.assertTrue(record.isolation_reported)
        self.assertEqual(len(self.engine.unconfirmed_reports), 1)
        login = self.engine.login(
            namespace_id="ns-db",
            username=self.issued.credential.username,
            password=self.issued.credential.password,
            now_ms=3000,
        )
        self.assertFalse(login.ok)

        checks = audit_hardened_engine(
            self.engine,
            recovery_ms=3000,
            recovery_limit_ms=3000,
            require_unconfirmed_reports=1,
        )
        failed = [(check.name, check.detail) for check in checks if not check.passed]
        self.assertEqual(failed, [])

    def test_journal_commit_failure_can_retry_without_duplicate_credential(self) -> None:
        self.engine.journal.fault.fail_next_commits = 1
        with self.assertRaises(StorageUnavailableError):
            self.engine.issue(
                namespace_id="ns-db", role_name="app", request_id="storage-retry"
            )
        self.engine.journal.fault.fail_next_commits = 0
        result = self.engine.issue(
            namespace_id="ns-db", role_name="app", request_id="storage-retry"
        )
        self.assertEqual(len(self.engine.credentials), 2)
        replay = self.engine.issue(
            namespace_id="ns-db", role_name="app", request_id="storage-retry"
        )
        self.assertTrue(replay.reused)
        self.assertEqual(result.credential.credential_id, replay.credential.credential_id)

    def test_file_journal_restart_verification_passes(self) -> None:
        report = run_file_journal_restart_verification()
        self.assertTrue(report["passed"], report)
        self.assertGreater(report["journal_lines"], 0)


if __name__ == "__main__":
    unittest.main()
