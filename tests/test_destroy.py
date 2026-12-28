from unittest import TestCase
from unittest.mock import patch
from scripts import destroy, scan
import json


class DestroyTests(TestCase):
    host = "a.example.org"
    verdict = dict(threat=True, active=True, serving=True, matched_domain=host,
                   lists={"primary_content": True}, checked_at="2026-12-28")

    def test_requires_consistent_exact_serving_verdicts(self):
        for change in ({"matched_domain": "example.org"}, {"active": False},
                       {"serving": False}, {"lists": {}}, {"threat": False}):
            with patch.object(destroy, "fetch", side_effect=[
                    self.verdict, {"verdict": {**self.verdict, **change}}]) as api:
                self.assertIsNone(destroy.collect(self.host))
                self.assertEqual(api.call_count, 2)

    def test_selected_evidence_only(self):
        investigation = {"verdict": self.verdict, "context": "untrusted",
                         "profile": {"brand": "Example", "gsb_flagged": False},
                         "assessment": {"risk": "high", "signals": [{"signal": "brand_in_name"}]}}
        intel = {"domain": self.host, "lifecycle": {"http_status": 200},
                 "ai": {"summary": "untrusted"}, "evidence": {"case_id": "abc", "screenshot_url": "untrusted"}}
        with patch.object(destroy, "fetch", side_effect=[
                self.verdict, investigation, {"found": True, "intel": intel}]):
            data = destroy.collect(self.host)
        self.assertNotIn("untrusted", str(data))
        self.assertFalse(data["profile"]["gsb_flagged"])
        report = "\n".join(destroy.render(self.host, data))
        self.assertIn("http_status=200", report)
        self.assertIn("case_id=abc", report)
        record = dict(phishdestroy=data, shared=None, dns=dict(records=[], cname=[]))
        with patch.object(scan, "urlopen") as api:
            api.return_value.__enter__.return_value.read.return_value = b'{}'
            scan.assess({self.host: record}, "fake")
            payload = json.loads(api.call_args.args[0].data)["contents"][0]["parts"][0]["text"]
            self.assertIn("Example", payload)
            self.assertNotIn("prediction", payload)

    def test_no_borrowed_intel(self):
        with patch.object(destroy, "fetch", side_effect=[
                self.verdict, {"verdict": self.verdict, "intel_domain": "example.org",
                               "profile": {"brand": "Wrong"}},
                {"found": True, "intel": {"domain": "example.org", "evidence": {"case_id": "wrong"}}}]):
            data = destroy.collect(self.host)
        self.assertNotIn("profile", data)
        self.assertNotIn("evidence", data)
