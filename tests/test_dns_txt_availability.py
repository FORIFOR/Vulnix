"""DNS TXT ownership proof is offered only where a TXT resolver exists.

The release image ships without nslookup. There a DNS TXT check could only ever
report "token not found", which reads like a failed proof. It must instead be
refused as unavailable: not offered, not attempted, and never treated as a failed
re-check of an existing proof.
"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegis import ownership, ownership_policy
from tests.test_real_service import RealServiceBase, TestRealServiceApi

NO_RESOLVER = patch("aegis.ownership.shutil.which", return_value=None)


class TestAvailability(unittest.TestCase):
    def test_follows_the_resolver_tool(self):
        with NO_RESOLVER:
            self.assertFalse(ownership.dns_txt_available())
        with patch("aegis.ownership.shutil.which", return_value="/usr/bin/nslookup"):
            self.assertTrue(ownership.dns_txt_available())

    def test_self_service_does_not_offer_it_without_a_resolver(self):
        url = "https://example.com/"
        with patch.dict(os.environ, {"VULNIX_OWNERSHIP_SELF_SERVICE": "1"}):
            with patch("aegis.ownership.shutil.which", return_value="/usr/bin/nslookup"):
                self.assertIn("dns_txt", ownership_policy.for_target("org_0123456789ab", url, 1e9))
            with NO_RESOLVER:
                found = ownership_policy.for_target("org_0123456789ab", url, 1e9)
        self.assertNotIn("dns_txt", found)
        self.assertIn("well_known", found)


class TestServiceRefusesIt(RealServiceBase):
    def test_refused_before_any_lookup_and_not_recorded_as_a_failure(self):
        self.svc.issue_ownership_challenge(url=self.url, approver="appr")
        with NO_RESOLVER, patch("aegis.ownership.subprocess.run") as run:
            with self.assertRaisesRegex(ValueError, "DNS TXT.*利用できません"):
                self.svc.verify_asset_ownership(url_or_host=self.url, method="dns_txt", actor="appr")
        run.assert_not_called()
        self.assertNotIn("asset.ownership_failed", [e["event"] for e in self.svc.audit.entries()])

    def test_an_existing_proof_is_not_revoked(self):
        self.onboard()
        with NO_RESOLVER:
            with self.assertRaises(ValueError):
                self.svc.verify_asset_ownership(url_or_host=self.url, method="dns_txt", actor="appr")
        self.assertTrue(self.svc.snapshot()["asset"]["scope_confirmed"])


class TestApiReportsAndRefusesIt(TestRealServiceApi):
    def test_me_reports_availability(self):
        with patch("aegis.ownership.shutil.which", return_value="/usr/bin/nslookup"):
            self.assertIs(self.call("/auth/me")[1]["dns_txt_available"], True)
        with NO_RESOLVER:
            self.assertIs(self.call("/auth/me")[1]["dns_txt_available"], False)

    def test_verify_route_refuses_it(self):
        appr = self.login("appr")
        self.call("/assets/challenge", {"url": self.url}, appr)
        with NO_RESOLVER, patch("aegis.ownership.subprocess.run") as run:
            code, body, _ = self.call("/assets/verify-ownership", {"url": self.url, "method": "dns_txt"}, appr)
        self.assertEqual(code, 409)       # the route's answer for a refused verification
        self.assertIn("DNS TXT による所有確認を利用できません", body["error"])
        run.assert_not_called()


# the imported base classes are not re-run from this module
del RealServiceBase, TestRealServiceApi

if __name__ == "__main__":
    unittest.main()
