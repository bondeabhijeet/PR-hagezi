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
            with patch("sys.argv", args), patch.dict(scan.os.environ, OPENAI_API_KEY="test"), \
                    patch.object(scan, "verify_dns", dns), patch.object(scan.subprocess, "run") as git, \
                    patch.object(scan, "assess", return_value="Needs observation") as ai:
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
            response.read.return_value = json.dumps(dict(status="completed", output=[
                dict(type="message", content=[dict(type="output_text", text="check\n``` @someone")])]))
            result = scan.assess("host.test", record, "test")
            self.assertNotIn("secret.example", api.call_args.args[0].data.decode())
            self.assertNotIn("`", result)
            self.assertNotIn("@", result)
