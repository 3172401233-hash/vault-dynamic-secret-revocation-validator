import unittest

from vault_dynamic_secret_validator import HardenedVaultEngine, ResourceLimits
from vault_dynamic_secret_validator.errors import VaultProtocolError
from vault_dynamic_secret_validator.models import PolicyStatus


class BindingAndPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = HardenedVaultEngine(limits=ResourceLimits())
        self.engine.register_namespace("ns-payments", "Payments")
        self.engine.register_namespace("ns-analytics", "Analytics")
        self.engine.publish_policy("ns-payments", "app")
        self.engine.publish_policy("ns-analytics", "app")

    def test_each_credential_has_unique_namespaced_binding(self) -> None:
        first = self.engine.issue(namespace_id="ns-payments", role_name="app", request_id="r1")
        second = self.engine.issue(namespace_id="ns-analytics", role_name="app", request_id="r2")
        self.assertNotEqual(first.credential.username, second.credential.username)
        self.assertIn("ns_payments", first.credential.username)
        self.assertIn("ns_analytics", second.credential.username)
        self.assertEqual(first.lease.credential_id, first.credential.credential_id)
        self.assertEqual(first.credential.lease_id, first.lease.lease_id)
        self.assertEqual(first.lease.account_generation_id, first.account.account_generation_id)
        self.assertEqual(first.lease.policy_version, first.policy_version)

        bindings = {
            (item.lease_id, item.namespace_id, item.role_key, item.account_generation_id)
            for item in self.engine.credentials.values()
        }
        self.assertEqual(len(bindings), len(self.engine.credentials))

    def test_issue_retry_is_idempotent(self) -> None:
        first = self.engine.issue(namespace_id="ns-payments", role_name="app", request_id="same-request")
        second = self.engine.issue(namespace_id="ns-payments", role_name="app", request_id="same-request")
        self.assertFalse(first.reused)
        self.assertTrue(second.reused)
        self.assertEqual(first.credential.credential_id, second.credential.credential_id)
        self.assertEqual(first.lease.lease_id, second.lease.lease_id)
        self.assertEqual(self.engine.metrics["issue_idempotent_replays"], 1)

    def test_login_enforces_namespace_and_password(self) -> None:
        issued = self.engine.issue(namespace_id="ns-payments", role_name="app", request_id="login-r")
        ok = self.engine.login(
            namespace_id="ns-payments",
            username=issued.credential.username,
            password=issued.credential.password,
        )
        self.assertTrue(ok.ok, ok.detail)
        read_back = self.engine.read_credential(
            credential_id=issued.credential.credential_id,
            namespace_id="ns-payments",
        )
        self.assertEqual(read_back.password, issued.credential.password)
        wrong_namespace = self.engine.login(
            namespace_id="ns-analytics",
            username=issued.credential.username,
            password=issued.credential.password,
            credential_id=issued.credential.credential_id,
        )
        self.assertFalse(wrong_namespace.ok)
        self.assertEqual(wrong_namespace.code, "CREDENTIAL_NOT_FOUND")
        bad_password = self.engine.login(
            namespace_id="ns-payments",
            username=issued.credential.username,
            password="wrong-password",
        )
        self.assertFalse(bad_password.ok)
        self.assertEqual(bad_password.code, "BAD_PASSWORD")

    def test_policy_rotation_is_monotonic_and_scoped(self) -> None:
        before = self.engine.issue(namespace_id="ns-payments", role_name="app", request_id="policy-before")
        second_version = self.engine.publish_policy("ns-payments", "app", now_ms=100)
        after = self.engine.issue(
            namespace_id="ns-payments", role_name="app", request_id="policy-after", now_ms=100
        )
        analytics = self.engine.issue(namespace_id="ns-analytics", role_name="app", request_id="analytics-policy")

        self.assertEqual(second_version.version, 2)
        self.assertEqual(before.lease.policy_version, 1)
        self.assertEqual(after.lease.policy_version, 2)
        self.assertEqual(analytics.lease.policy_version, 1)
        state = self.engine.policies[before.role_key]
        self.assertEqual([version.version for version in state.versions], [1, 2])
        self.assertEqual(state.versions[0].status, PolicyStatus.SUPERSEDED)
        self.assertEqual(state.current.checksum, after.lease.policy_checksum)

        renewed = self.engine.renew_lease(before.lease.lease_id, request_id="renew-after-rotation", now_ms=200)
        self.assertEqual(renewed.renew_count, 1)
        self.assertEqual(before.lease.policy_version, 1)

    def test_revoked_lease_cannot_renew(self) -> None:
        issued = self.engine.issue(namespace_id="ns-payments", role_name="app", request_id="revoke-renew")
        self.engine.revoke_lease(issued.lease.lease_id)
        with self.assertRaises(VaultProtocolError) as context:
            self.engine.renew_lease(issued.lease.lease_id)
        self.assertEqual(context.exception.code, "CREDENTIAL_REVOKED")


if __name__ == "__main__":
    unittest.main()
