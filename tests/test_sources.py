from unittest import TestCase
from unittest.mock import patch
import json
from scripts import scan, destroy


class SourceTests(TestCase):
    def test_phishing_urls_keep_only_exact_host(self):
        raw = ("https://A.Example.org/login?token=secret\nhttp://a.example.org:80/x\n"
               "https://user@bad.example\nhttp://127.0.0.1\nftp://bad.test\nhttps://a.test:bad")
        self.assertEqual(scan.parse_source(scan.OPENPHISH, raw), ["a.example.org"])

    def test_fraud_warning_domain_list(self):
        raw = "# comment\nFRAUD.example.\nfraud.example\n192.0.2.1\nhttps://wrong.test"
        self.assertEqual(scan.parse_source(scan.CERT_PL, raw), ["fraud.example"])

    def test_web3_excludes_allowlist_and_fuzzy_names(self):
        config = dict(blacklist=["scam.test", "a.good.test", "good.test"], whitelist=["GOOD.test"],
                      fuzzylist=["unrelated.test"])
        self.assertEqual(scan.parse_source(scan.METAMASK, json.dumps(config)), ["scam.test"])
        with self.assertRaises(ValueError):
            scan.parse_source(scan.METAMASK, "{}")

    def test_community_requires_two_distinct_vendors_and_exact_verdict(self):
        host = "example.org"
        check = dict(threat=True, active=True, serving=True, matched_domain=host,
                     lists={"community_content": True})
        self.assertFalse(destroy.confirmed(check, host))
        self.assertFalse(destroy.confirmed(check, "www.example.org", "community"))
        for vendors, accept in [([], False), (["A", "a"], False), (["A", "B"], True)]:
            intel = dict(domain=host, reputation=dict(vt_vendors=vendors))
            with patch.object(destroy, "fetch", side_effect=[
                    check, {"verdict": check}, {"found": True, "intel": intel}]):
                self.assertEqual(bool(destroy.collect(host, "community")), accept)

    def test_balanced_sampling_excludes_seen_and_deduplicates(self):
        data = {f"d{i}.test": [scan.FEED_URL] for i in range(100)}
        data["seen.test"] = [scan.COMMUNITY]
        data["rare.test"] = [scan.COMMUNITY, scan.OPENPHISH, scan.CERT_PL]
        picked = scan.sample_sources(data, {"seen.test"}, 2, "seed")
        self.assertIn("rare.test", picked)
        self.assertNotIn("seen.test", picked)
        self.assertEqual(len(set(picked)), 2)
