from datetime import datetime, timezone, timedelta
from io import BytesIO
from unittest import TestCase
from unittest.mock import patch

from scripts import mirror


class MirrorTests(TestCase):
    now = datetime(2026, 12, 31, 22, tzinfo=timezone.utc)
    data = (b"[Adblock Plus]\n! Last modified: 31 Dec 2026 18:49 UTC\n"
            b"! Number of entries: 3\n||facebook-support-189876.de^\n"
            b"||binance-bn.cn^\n||ehay.item.dis-labs.com^\n")

    def test_live_exact_parent_and_cname(self):
        queue = {name: {"dns": {"cname": []}} for name in [
            "facebook-support-189876.de", "365.binance-bn.cn", "jys.binance-bn.cn",
            "www.ehay.item.dis-labs.com", "notbinance-bn.cn", "alias.example"]}
        queue["alias.example"]["dns"]["cname"] = ["jys.binance-bn.cn"]
        with patch.object(mirror, "LISTS", ("tif",)), patch.object(mirror, "urlopen", return_value=BytesIO(self.data)), patch.object(mirror, "datetime", wraps=datetime) as clock:
            clock.now.return_value = self.now
            mirror.filter_queue(queue)
        self.assertEqual(list(queue), ["notbinance-bn.cn"])

    def test_incomplete_or_stale_mirror_stops_review(self):
        for content in (b"", b"<html>Unavailable", self.data.rsplit(b"||", 1)[0],
                        self.data.replace(b"||", b"@@||")):
            with self.assertRaises(RuntimeError):
                mirror.parse("tif", content, set(), self.now)
        with self.assertRaisesRegex(RuntimeError, "Stale"):
            mirror.parse("tif", self.data, set(), self.now + timedelta(hours=12))

    def test_unavailable_list_stops_review(self):
        with patch.object(mirror, "urlopen", side_effect=TimeoutError()):
            with self.assertRaises(TimeoutError):
                mirror.filter_queue({"host.test": {"dns": {"cname": []}}})
