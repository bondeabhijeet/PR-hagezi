import unittest
import tempfile
from pathlib import Path
from scripts.scan import domains_in_feed, normalize, dns_parse, find_coverage, coverage_status, shared_host


class ScanTests(unittest.TestCase):
    def test_feed(self):
        assert domains_in_feed('Foo.example\nfoo.example\n127.0.0.1\nhttps://foo.example/x\n') == ['foo.example']
        assert normalize('A.Example.Org.') == 'a.example.org'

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

    def test_shared(self):
        assert shared_host('user.pages.dev') == 'pages.dev'
        assert shared_host('anotherexample.org') is None


if __name__ == '__main__':
    unittest.main()
