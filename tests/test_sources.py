from unittest import TestCase
from unittest.mock import patch
import json
from scripts import scan, destroy


class SourceTests(TestCase):
    def test_tweetfeed_only_explicit_phishing_domains(self):
        raw = ("date,user,domain,a.test,#Phishing #example,link\n"
               "date,user,domain,b.test,#malware,link\n"
               "date,user,domain,c.test,#phishingtest,link\n"
               "date,user,url,https://d.test/login,#phishing,link\n"
               "date,user,ip,192.0.2.1,#phishing,link")
        self.assertEqual(scan.parse_source(scan.TWEETFEED, raw), ["a.test"])

    def test_web3_json_requires_domain_array(self):
        names = ["A.test", "a.test", "*.test", "https://b.test/", "127.0.0.1"]
        self.assertEqual(scan.parse_source(scan.SCAMSNIFFER, json.dumps(names)), ["a.test"])
        for value in ({}, [None]):
            with self.assertRaises(ValueError):
                scan.parse_source(scan.SCAMSNIFFER, json.dumps(value))

    def test_phishunt_urls_and_hostnames(self):
        paths = {}
        raw = "https://login.test/session?secret=1\nhttp://other.test\nthird.test\nhttp://127.0.0.1"
        self.assertEqual(scan.parse_source(scan.PHISHUNT, raw, paths), ["login.test","other.test","third.test"])
        self.assertEqual(paths, {})

    def test_domain_feeds_preserve_subdomains(self):
        for url in (scan.ARMY, scan.DATABASE):
            with self.subTest(url=url):
                raw = "# comment\nlogin.Example.org\nhttps://bad.test\n127.0.0.1"
                self.assertEqual(scan.parse_source(url, raw), ["login.example.org"])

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

    def test_primary_retains_half_even_with_many_specialist_feeds(self):
        data = {f"{i}-{j}.test": [url] for i, url in enumerate(scan.DEFAULT_FEEDS) for j in range(100)}
        picked = scan.sample_sources(data, set(), 100, "seed")
        self.assertEqual(len(set(picked)), 100)
        self.assertGreaterEqual(sum(scan.FEED_URL in data[h] for h in picked), 50)
        self.assertEqual({data[h][0] for h in picked}, set(scan.DEFAULT_FEEDS))

class IndependentEvidenceTests(TestCase):
    def setUp(self):
        from datetime import datetime, timezone
        self.host = "host.test"
        page = dict(domain=self.host, url="https://host.test/login", title="Example", status=200)
        task = dict(domain=self.host, url=page["url"], uuid="aaaa1111-1111-1111-1111-111111111111")
        self.obs = datetime.now(timezone.utc), dict(page=page, task=task)

    def test_openphish_needs_matching_path(self):
        paths = {}
        scan.parse_source(scan.OPENPHISH, "https://host.test/login?token=hidden", paths)
        self.assertEqual(paths, {self.host: {"/login"}})
        self.assertTrue(scan.external_evidence(self.host, [scan.OPENPHISH], self.obs, paths))
        self.obs[1]["page"]["url"] = "https://host.test/"
        self.assertIsNone(scan.external_evidence(self.host, [scan.OPENPHISH], self.obs, paths))
        self.assertIsNone(scan.external_evidence(self.host, [scan.OPENPHISH, scan.ARMY], self.obs, paths))

    def test_stale_warning_redirect_and_error_are_excluded(self):
        from datetime import timedelta
        for source in scan.CATEGORIES:
            for change in (dict(status=403), dict(title="Suspected Phishing"), dict(domain="other.test")):
                changed = dict(self.obs[1], page={**self.obs[1]["page"], **change})
                self.assertIsNone(scan.external_evidence(self.host, [source], (self.obs[0], changed),
                                                         {self.host: {"/login"}}))
            old = self.obs[0] - timedelta(hours=7), self.obs[1]
            self.assertIsNone(scan.external_evidence(self.host, [source], old, {self.host: {"/login"}}))

    def test_specialist_feeds_work_with_both_destroy_feeds_offline(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        def feed(url, file, paths):
            if url not in scan.CATEGORIES:
                raise OSError("offline")
            paths[self.host] = {"/login"}
            return [self.host]
        with TemporaryDirectory() as folder:
            queue = Path(folder) / "queue"
            report = Path(folder) / "report"
            args = ["scan", "--queue-file", str(queue), "--report-file", str(report)]
            from datetime import datetime, timezone
            with patch.object(scan.listseek, "filter_queue", return_value=(58, "now")), \
                    patch.object(scan.mirror, "check", return_value=({}, datetime.now(timezone.utc))), \
                    patch("sys.argv", args), patch.object(scan, "get_feed", feed), \
                    patch.object(scan.subprocess, "run") as git, patch.object(destroy, "collect") as collect, \
                    patch.object(scan, "verify_dns", return_value=dict(verified=True, checks={}, records=[], cname=[])), \
                    patch.object(scan, "scan_checkout", return_value=({}, 1)), \
                    patch.object(scan.observations, "lookup", return_value={self.host: self.obs}):
                git.return_value.returncode = 0
                git.return_value.stdout = "123"
                for source in scan.CATEGORIES:
                    with patch.object(scan, "DEFAULT_FEEDS", [scan.FEED_URL, scan.COMMUNITY, source]):
                        scan.main()
                        self.assertEqual(json.loads(queue.read_text())[self.host]["observation"]["source"],
                                         scan.CATEGORIES[source])
                        self.assertIn("urlscan.io/result/", report.read_text(encoding="utf8"))
                collect.assert_not_called()
