"""Per-target diagnosis permits: only an operator-approved organization and origin,
inside its window and run budget; any defect in the file allows nothing."""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from aegis import diagnosis_policy as dp

ORG = "org_0123456789ab"


def permit(**over):
    now = int(time.time())
    row = {"id": "reachmade-1", "org": ORG, "url": "https://reachmade.com/", "not_before": now - 60,
           "expires_at": now + 3600, "max_runs": 2, "requested_by": "horio", "approved_by": "approver",
           "stop_contact": "operator phone"}
    row.update(over)
    return row


class TestDiagnosisPolicy(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = Path(self.tmp.name) / "diagnosis-policy.json"
        env = patch.dict(os.environ, {"VULNIX_DIAGNOSIS_POLICY_FILE": str(self.file)})
        env.start()
        self.addCleanup(env.stop)

    def write(self, rows, mode=0o600):
        self.file.write_text(json.dumps(rows))
        self.file.chmod(mode)

    def test_the_gate_is_on_only_when_a_file_is_named(self):
        self.assertTrue(dp.required())
        with patch.dict(os.environ, {"VULNIX_DIAGNOSIS_POLICY_FILE": ""}):
            self.assertFalse(dp.required())

    def test_an_open_permit_for_this_org_and_origin_is_found(self):
        self.write([permit()])
        self.assertEqual(dp.find(ORG, "https://reachmade.com/", time.time()).id, "reachmade-1")

    def test_another_org_or_origin_gets_nothing(self):
        self.write([permit()])
        self.assertIsNone(dp.find("org_ba9876543210", "https://reachmade.com/", time.time()))
        self.assertIsNone(dp.find(ORG, "https://other.example.com/", time.time()))

    def test_outside_the_window_gets_nothing(self):
        now = int(time.time())
        self.write([permit(not_before=now + 600, expires_at=now + 3600)])
        self.assertIsNone(dp.find(ORG, "https://reachmade.com/", now))
        self.write([permit(not_before=now - 7200, expires_at=now - 60)])
        self.assertIsNone(dp.find(ORG, "https://reachmade.com/", now))

    def test_a_defect_anywhere_in_the_file_allows_nothing(self):
        now = int(time.time())
        bad = [
            permit(approved_by="horio"),                       # requester approved own request
            permit(expires_at=now + 8 * 86400),                # window longer than 7 days
            permit(max_runs=0), permit(max_runs=21),
            permit(stop_contact=""),
            permit(url="https://reachmade.com"),               # not the normalized origin
            permit(url="http://lab.test:18081/"),              # the lab is not a real site
            permit(org="not-an-org"),
            {**permit(), "extra": 1},
        ]
        for row in bad:
            with self.subTest(row=row):
                self.write([permit(id="good", url="https://ok.example.com/"), row])
                self.assertEqual(dp.load(), {})
        self.write([permit(), permit(id="dup")])               # two permits for one org/origin
        self.assertEqual(dp.load(), {})

    def test_a_file_others_can_write_allows_nothing(self):
        self.write([permit()], mode=0o666)
        self.assertEqual(dp.load(), {})

    def test_the_run_budget_is_spent_once_per_run(self):
        self.write([permit(max_runs=2)])
        p = dp.find(ORG, "https://reachmade.com/", time.time())
        self.assertTrue(dp.use(p))
        self.assertTrue(dp.use(p))
        self.assertFalse(dp.use(p))                           # third run refused


if __name__ == "__main__":
    unittest.main()
