from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import json
from scripts import scan


class ReviewTests(TestCase):
    def test_filter_before_ai_and_clear_old_queue(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            for name, rules in zip(scan.LIST_DIRS, [
                "||actor^\n@@||safe.test^\n||*.agency^$denyallow=x.agency\n",
                "*.parent.test\n",
                "alias.test CNAME .\n",
                "||known.test^\n@@||known.test^\n",
            ]):
                (root / name).mkdir()
                (root / name / "list.txt").write_text(rules)
            feed = root / "feed"
            feed.write_text("a.actor\nx.agency\na.parent.test\nsafe.test\nknown.test\nvia.test\nnotparent.test")
            queue, report = root / "queue", root / "report"
            args = ["scan", "--hagezi-dir", folder, "--feed-file", str(feed),
                    "--queue-file", str(queue), "--report-file", str(report),
                    "--seen-file", str(root / "seen")]
            def dns(host):
                return dict(verified=True, checks={}, records=[], cname=["alias.test"] if host == "via.test" else [])
            with patch("sys.argv", args), patch.object(scan.os, "environ", {"GEMINI_FREE_API_KEYS": "test"}), \
                    patch.object(scan, "verify_dns", dns), patch.object(scan.subprocess, "run") as git, \
                    patch.object(scan, "assess", return_value={"notparent.test":"Needs observation"}) as ai:
                git.return_value.returncode = 0
                git.return_value.stdout = "123"
                scan.main()
                self.assertEqual(list(json.loads(queue.read_text())), ["notparent.test"])
                ai.assert_called_once()
                body = report.read_text(encoding="utf-8")
                self.assertIn("Needs observation", body)
                self.assertEqual(body.count("- [ ]"), 8)
                self.assertIn("Which website or app accesses", body)
                ai.side_effect = TimeoutError()
                scan.main()
                self.assertNotIn("AI draft", report.read_text(encoding="utf-8"))
                feed.write_text("safe.test")
                scan.main()
                self.assertEqual(ai.call_count, 2)
                self.assertEqual(json.loads(queue.read_text()), {})

    def test_ai_payload_and_output(self):
        record = dict(shared=None, sources=["https://secret.example/key"], dns=dict(records=[], cname=[]))
        with patch.object(scan, "urlopen") as api:
            response = api.return_value.__enter__.return_value
            def run(rows):
                response.read.return_value = json.dumps({"candidates": [{
                    "finishReason": "STOP",
                    "content": {"parts": [{"text": json.dumps(rows)}]}}]})
                return scan.assess({"host.test":record, "other.test":record}, "test")
            rows = [{"hostname":"other.test", "reason":"other.test evidence"},
                    {"hostname":"host.test", "reason":"host.test @someone"}]
            result = run(rows)
            api.assert_called_once()
            payload = json.loads(api.call_args.args[0].data)
            self.assertEqual(len(json.loads(payload["contents"][0]["parts"][0]["text"])), 2)
            self.assertNotIn("tools", payload)
            self.assertIn("gemini-4-hydrogen:", api.call_args.args[0].full_url)
            self.assertEqual(payload["generationConfig"]["thinkingConfig"]["thinkingLevel"], "XHIGH")
            self.assertNotIn("secret.example", str(payload))
            self.assertNotIn("@", result["host.test"])
            self.assertEqual(run(rows[:1]), {})
            self.assertEqual(run(rows[:1]*2), {})
            rows[0]["reason"] = "host.test evidence"
            self.assertEqual(run(rows), {})

    @patch("scripts.scan.time.sleep")
    def test_failover_retries_whole_batch(self, sleep):
        from io import BytesIO
        from urllib.error import HTTPError
        queue = {"a.test": {}, "b.test": {}}
        failures = [HTTPError("url", 400, "", {}, BytesIO(b"API_KEY_INVALID")),
                    HTTPError("url", 429, "", {}, None), TimeoutError()]
        with patch.object(scan.os, "environ", {"GEMINI_FREE_API_KEYS": "one\none,two; three four"}), \
                patch.object(scan, "assess", side_effect=failures + [{"a.test":"A","b.test":"B"}]) as ai:
            scan.assess_queue(queue)
        self.assertEqual([c.args[1] for c in ai.call_args_list], ["one","two","three","four"])
        self.assertTrue(all(c.args[0] is queue for c in ai.call_args_list))
        self.assertEqual(queue["a.test"]["assessment"], "A")
        self.assertEqual(queue["b.test"]["assessment"], "B")

    def test_refusal_does_not_rotate(self):
        with patch.object(scan.os, "environ", {"GEMINI_FREE_API_KEYS": "one,two"}), \
                patch.object(scan, "assess", return_value=None) as ai:
            queue = {"a.test": {}}
            scan.assess_queue(queue)
            ai.assert_called_once()
            self.assertEqual(queue["a.test"], {})

    def test_upstream_empty_file_vs_local_truncation(self):
        import subprocess
        with TemporaryDirectory() as folder:
            def git(*args):
                subprocess.run(["git", "-C", folder, *args], check=True, stdout=subprocess.PIPE)

            git("init")
            root = Path(folder) / "wildcard"
            root.mkdir()
            (root / "mutti-onlydomains.txt").touch()
            real = root / "multi-onlydomains.txt"
            real.write_text("covered.test\n")
            git("add", "wildcard")
            git("-c", "user.name=Test", "-c", "user.email=test@example.org",
                "-c", "commit.gpgsign=false", "commit", "-m", "fixture")
            matches, count = scan.find_coverage(root, {"covered.test"})
            self.assertEqual(count, 1)
            self.assertTrue(matches["covered.test"])
            real.write_text("")
            with self.assertRaisesRegex(RuntimeError, "Unexpected empty list"):
                scan.find_coverage(root, set())
            real.unlink()
            with self.assertRaisesRegex(RuntimeError, "No nonempty"):
                scan.find_coverage(root, set())

    def test_gemini_diagnostic_does_not_repeat_provider_details(self):
        raw = b'The Gemini API free tier is not available for this project. private-id'
        self.assertEqual(scan.gemini_error(raw), 'free tier is not available for this project')
        self.assertEqual(scan.gemini_error(b'private-id'), 'unknown provider error')

    def test_no_mixed_key_fallback(self):
        with patch.object(scan.os, "environ", {"GEMINI_API_KEYS": "paid", "GEMINI_API_KEY": "paid"}), patch.object(scan, "assess") as ai:
            scan.assess_queue({"a.test": {}})
            ai.assert_not_called()
