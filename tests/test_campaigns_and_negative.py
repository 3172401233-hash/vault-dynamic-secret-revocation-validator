import unittest

from vault_dynamic_secret_validator.scenario import (
    run_canonical_campaign,
    run_interleaving_matrix,
    run_legacy_campaign,
    run_resource_limit_verification,
)

EXPECTED_LEGACY_CODES = {
    "CROSS_NAMESPACE_USERNAME_REUSE",
    "REVOCATION_ACK_WITHOUT_CONFIRMATION",
    "OLD_CREDENTIAL_LOGIN_AFTER_REVOKE",
    "OLD_CREDENTIAL_REUSED_AFTER_RESTART",
    "PENDING_REVOCATION_LOST_ON_RESTART",
    "STALE_LEASE_RENEWED",
    "POLICY_PATH_BINDING_MISSING",
    "POLICY_CROSS_NAMESPACE_LEAK",
    "MEMORY_LIMIT_NOT_ENFORCED",
}


class CampaignTests(unittest.TestCase):
    def test_canonical_campaign_has_no_violations(self) -> None:
        campaign = run_canonical_campaign()
        self.assertTrue(campaign.passed, campaign.violations)
        self.assertEqual(campaign.violations, [])
        self.assertLessEqual(campaign.recovery_ms, 3000)
        failed_checks = [
            (check.name, check.code, check.detail)
            for check in campaign.checks
            if not check.passed
        ]
        self.assertEqual(failed_checks, [])

    def test_all_eight_fault_families_pass_matrix(self) -> None:
        results = run_interleaving_matrix(seed_count=8, base_seed=1000)
        self.assertEqual([result.seed % 8 for result in results], list(range(8)))
        for campaign in results:
            self.assertTrue(campaign.passed, (campaign.seed, campaign.violations))
            self.assertLessEqual(campaign.recovery_ms, 3000)
            failed = [
                (check.name, check.detail)
                for check in campaign.checks
                if not check.passed
            ]
            self.assertEqual(failed, [], campaign.seed)

    def test_permanent_uncertain_matrix_cases_report(self) -> None:
        results = run_interleaving_matrix(seed_count=8, base_seed=1006)
        permanent = [campaign for campaign in results if campaign.seed % 8 in {6, 7}]
        self.assertEqual(len(permanent), 2)
        for campaign in permanent:
            self.assertTrue(campaign.passed, campaign.violations)
            self.assertTrue(campaign.reports)
            self.assertEqual(campaign.recovery_ms, 3000)

    def test_legacy_control_reproduces_all_required_incidents(self) -> None:
        campaign = run_legacy_campaign()
        self.assertTrue(campaign.passed)
        self.assertTrue(EXPECTED_LEGACY_CODES.issubset(set(campaign.violations)), campaign.violations)

    def test_resource_limit_verification_passes(self) -> None:
        report = run_resource_limit_verification()
        self.assertTrue(report["passed"], report["checks"])
        self.assertGreaterEqual(len(report["detections"]), 4)


if __name__ == "__main__":
    unittest.main()
