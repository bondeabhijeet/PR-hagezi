from unittest import TestCase
from unittest.mock import patch
from scripts import destroy, scan


class DestroyTests(TestCase):
    def test_parent_response_is_a_candidate_mismatch(self):
        with patch.object(destroy, "urlopen") as api:
            response = api.return_value.__enter__.return_value
            response.read.return_value = b'{"domain":"example.org"}'
            with self.assertRaises(destroy.DomainMismatch):
                destroy.collect("www.example.org")
            response.read.return_value = b'{"error":"unavailable"}'
            with self.assertRaisesRegex(ValueError, "Missing"):
                destroy.collect("www.example.org")

    host = "a.example.org"
    verdict = dict(threat=True, active=True, serving=True, matched_domain=host,
                   lists={"primary_content": True}, liveness_checked_at="2026-12-28")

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
        draft = "\n".join(scan.issue_draft(self.host, {"phishdestroy": data}))
        self.assertIn(f"PhishDestroy lists {self.host}", draft)
        self.assertIn("2026-12-28", draft)
        self.assertNotIn("untrusted", draft)


    def test_no_borrowed_intel(self):
        with patch.object(destroy, "fetch", side_effect=[
                self.verdict, {"verdict": self.verdict, "intel_domain": "example.org",
                               "profile": {"brand": "Wrong"}},
                {"found": True, "intel": {"domain": "example.org", "evidence": {"case_id": "wrong"}}}]):
            data = destroy.collect(self.host)
        self.assertNotIn("profile", data)
        self.assertNotIn("evidence", data)

    def test_reject_warning_shared_and_stale_pages_even_with_http_200(self):
        from datetime import datetime, timezone
        now = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
        listing = dict(liveness="serving", liveness_checked_at=now.isoformat())
        life = dict(site_status="alive", http_status=200, last_alive=now.isoformat())
        good = dict(listing=listing, lifecycle=life, page_title="Sign in")
        self.assertIsNone(destroy.exclusion(good, now))
        for change in (
            dict(page_title="Suspected Phishing | Cloudflare"), dict(page_title=""),
            dict(infrastructure={"shared_platform": True}), dict(profile={"ip_platform": True}),
            dict(lifecycle=dict(life, http_status=403)), dict(lifecycle=dict(life, killed_at="today")),
            dict(lifecycle=dict(life, last_alive="2026-12-27T11:59:00Z")),
            dict(listing=dict(listing, liveness_checked_at="2026-12-28T05:59:00Z")),
            dict(listing=dict(listing, liveness_checked_at=None)), dict(lifecycle={}),
        ):
            with self.subTest(change=change):
                self.assertIsNotNone(destroy.exclusion({**good, **change}, now))
