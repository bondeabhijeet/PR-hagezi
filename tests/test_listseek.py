from unittest import TestCase
from unittest.mock import patch
from scripts import listseek
import json


class ListseekTests(TestCase):
    rules = {"com", "uk", "co.uk", "*.ck", "!www.ck", "pages.dev"}

    def test_family(self):
        self.assertEqual(listseek.family("a.b.example.co.uk", self.rules),
                         {"a.b.example.co.uk", "b.example.co.uk", "example.co.uk", "*.example.co.uk"})
        self.assertEqual(listseek.family("www.ck", self.rules), {"www.ck", "*.www.ck"})
        self.assertFalse(listseek.family("a.ck", self.rules))
        self.assertFalse(listseek.family("co.uk", self.rules))
        self.assertFalse(listseek.family("invalid.unknown", self.rules))

    def response(self, group):
        return dict(lists={"tif": {}}, queried=1, missing=[], failed=[], invalid=0, stale=0,
                    partial=False, truncated=False, skippedBoth=0,
                    results=[dict(display=name, core=name.removeprefix("*."), rows=[], dns="ok",
                                  dead=False, removed=[], incomplete=False) for name in group])

    def test_reject_invalid_coverage(self):
        for change in (dict(missing=["tif"]), dict(queried=0), dict(partial=True), dict(invalid=1),
                       dict(truncated=True), dict(stale=1), dict(failed=["tif"]), dict(results=[]),
                       dict(lists={"fake": {}})):
            with self.assertRaises(RuntimeError):
                listseek.validate({**self.response(["a.com"]), **change}, ["a.com"], {"tif"})

    def test_wildcard_sibling_alias_and_incomplete(self):
        from urllib.parse import parse_qs, urlsplit
        def search(url):
            query = parse_qs(urlsplit(url).query)
            self.assertEqual(query["nrd_dga"], ["1"])
            data = self.response(query["domains"][0].splitlines())
            for row in data["results"]:
                if row["display"] == "*.bad.com":
                    row["rows"] = [{"kind":"block","rule":"||other.bad.com^"}]
                if row["display"] == "unknown.com":
                    row["incomplete"] = True
            return json.dumps(data)
        queue = {host: {"dns":{"cname":[]}} for host in ("a.bad.com","alias.com","unknown.com","good.com")}
        queue["alias.com"]["dns"]["cname"] = ["target.bad.com"]
        with patch.object(listseek, "suffix_rules", return_value=self.rules), \
                patch.object(listseek, "catalog", return_value={"tif"}), patch.object(listseek, "read", search):
            listseek.filter_queue(queue)
        self.assertEqual(list(queue), ["good.com"])
        self.assertEqual(queue["good.com"]["listseek"]["queries"], ["*.good.com","good.com"])
