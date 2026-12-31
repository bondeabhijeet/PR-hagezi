from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import json
from scripts import scan


class ReviewTests(TestCase):
    def test_filter_candidates_and_clear_old_queue(self):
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
            feed.write_text("a.actor\nx.agency\na.parent.test\nsafe.test\nknown.test\nvia.test\ncloud-shared-preview.pre-signen.workers.dev\naliasplatform.test\nnotparent.test")
            queue, report = root / "queue", root / "report"
            args = ["scan", "--hagezi-dir", folder, "--feed-file", str(feed),
                    "--queue-file", str(queue), "--report-file", str(report),
                    "--seen-file", str(root / "seen")]
            checked = set()
            def dns(host):
                checked.add(host)
                return dict(verified=True, checks={}, records=[], cname={"via.test": ["alias.test"], "aliasplatform.test": ["tenant.pages.dev"]}.get(host, []))
            with patch("sys.argv", args), patch.object(scan, "verify_dns", dns), patch.object(scan.subprocess, "run") as git, \
                    patch.object(scan, "urlopen") as http:
                git.return_value.returncode = 0
                git.return_value.stdout = "123"
                scan.main()
                self.assertEqual(checked, {"via.test", "aliasplatform.test", "notparent.test"})
                self.assertEqual(list(json.loads(queue.read_text())), ["notparent.test"])
                body = report.read_text(encoding="utf-8")
                self.assertIn("Behavioral evidence is still required", body)
                self.assertEqual(body.count("- [ ]"), 8)
                self.assertIn("Which website or app accesses", body)
                feed.write_text("safe.test")
                scan.main()
                http.assert_not_called()
                self.assertEqual(json.loads(queue.read_text()), {})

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
