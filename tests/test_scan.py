import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import tempfile
from pathlib import Path
from scripts.scan import domains_in_feed, normalize, dns_parse, find_coverage, coverage_status, classify_coverage, shared_host, FEED_URL, get_feed


class ScanTests(unittest.TestCase):
    def test_feed(self):
        assert domains_in_feed('Foo.example\nfoo.example\n127.0.0.1\nhttps://foo.example/x\n') == ['foo.example']
        assert normalize('A.Example.Org.') == 'a.example.org'

    def test_feed_url_uses_official_host(self):
        assert FEED_URL == 'https://api.destroy.tools/v1/feed/primary_content.txt'

    def test_feed_http_404_has_actionable_error(self):
        with patch('scripts.scan.urlopen', side_effect=HTTPError(FEED_URL, 404, 'Not Found', {}, None)):
            with self.assertRaisesRegex(RuntimeError, r'HTTP 404.*api.destroy.tools'):
                get_feed(FEED_URL, None)

    def test_dns(self):
        data = ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 123\nexample.com. 60 IN A 93.184.215.14\n'
        result = dns_parse(data, 0)
        assert result['status'] == 'NOERROR'
        assert result['answers'] == [{'type': 'A', 'value': '93.184.215.14'}]
        assert dns_parse(';; status: NXDOMAIN', 0)['status'] == 'NXDOMAIN'

    def test_parent_and_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            (p / 'fake.txt').write_text('||example.org^\n@@||safe.example.net^\n||example.net^\n')
            match, count = find_coverage(p, {'a.example.org', 'safe.example.net', 'unrelated.test'})
            assert count == 1
            assert coverage_status(match['a.example.org']) == 'covered'
            assert coverage_status(match['safe.example.net']) == 'ambiguous (block and exception rules)'
            assert coverage_status(match['unrelated.test']) == 'not found in scanned adblock files'

    def test_exception_only_is_eligible_with_warning(self):
        dns = {"cname": []}
        exceptions = [{"exception": True, "file": "a.txt", "line": 2, "rule": "@@||example.org^"}]
        blocked, warnings = classify_coverage("x.example.org", dns, {"x.example.org": exceptions})
        assert not blocked
        assert "exception" in warnings[0]

    def test_ordinary_block_rule_is_rejected(self):
        dns = {"cname": []}
        blocks = [{"exception": False, "file": "a.txt", "line": 2, "rule": "||example.org^"}]
        blocked, warnings = classify_coverage("x.example.org", dns, {"x.example.org": blocks})
        assert blocked == blocks
        assert not warnings

    def test_shared(self):
        assert shared_host('user.pages.dev') == 'pages.dev'
        assert shared_host('anotherexample.org') is None


if __name__ == '__main__':
    unittest.main()
