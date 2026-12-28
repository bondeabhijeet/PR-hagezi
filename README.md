# HaGeZi domain review (GitHub Issues)

This scheduled GitHub Actions workflow finds potentially missing phishing domains and creates **review issues in your own repository**, not pull requests and not upstream HaGeZi issues. Nothing is submitted to HaGeZi automatically.

## How it works

Every six hours (or on manual Run workflow):
1. Read domains already posted in previously generated review issues (including closed issues), to avoid repeated proposals.
2. Download two Phishing.Database domain lists: [NEW today](https://phish.co.za/latest/phishing-domains-NEW-today.txt) and [ACTIVE](https://phish.co.za/latest/phishing-domains-ACTIVE.txt). Download them 10 seconds apart as requested by the provider. A source may fail, but all sources failing makes the run fail.
3. Rotate the selection of up to 150 unseen domains for each GitHub Actions run, preventing the first 150 of a large active feed from being checked forever.
4. Run `dig` A, AAAA and CNAME lookups against system DNS and `1.1.1.1`.
5. Shallow-clone HaGeZi and check published `adblock/*.txt` rules for exact, parent and observed CNAME coverage. Exclude clear blocking matches, **but retain exception-only or ambiguous rules as review warnings**.
6. Create one new **GitHub issue in this repository** for a batch of up to 20 candidates, with DNS evidence, coverage cautions, feed attribution and incomplete HaGeZi issue drafts. If none qualify, no issue is created.

The run prints diagnostic counts such as `DNS_NOT_VERIFIED`, `ALREADY_BLOCKED`, and `QUEUE_LIMIT`; the first five rejected domains per category show a sample reason and, for covered domains, an actual file/line/rule.

## Setup

1. Enable GitHub Actions in the repository and grant **Issues: write** to the workflow's `GITHUB_TOKEN` (declared in `.github/workflows/review.yml`). The repository must allow GitHub Issues.
2. Open **Actions → Investigate missing HaGeZi domains → Run workflow**.
3. Review new issues in this repository. Closing an issue marks its candidate domains as previously seen, so future runs do not propose them again.

**You no longer need GitHub Actions permission to create PRs.** No branch, commit, or PR is created by the scan.

## Important limitations

- Feed inclusion + working DNS **does not prove maliciousness**. Do not forward an auto-generated review issue as a completed HaGeZi report.
- Only `adblock/*.txt` coverage is checked. Review [HaGeZi listseek](https://hagezi-mirror.dnsbunker.org/listseek.php) to verify all formats, parent rules, CNAMEs, allowlists, and list variants.
- The script does not visit risky pages or run VirusTotal, URLhaus, ThreatFox, RDAP or previous HaGeZi-issue search.
- A domain on shared hosting may be legitimate; the report flags common shared-host suffixes for extra scrutiny.
- HaGeZi's denylist issue template requires details about which website/app contacted the domain and local multiday blocking without breakage. These remain explicitly unverified until you investigate them.
- The Phishing.Database provider rate-limits downloads; avoid increasing schedule frequency without caching.
- The workflow does not persist failed/covered domains. It rotates the sample and avoids re-reporting only domains already included in generated review issues.

## Run locally

```bash
sudo apt-get install -y dnsutils git
git clone --depth 1 --filter=blob:none --sparse https://github.com/hagezi/dns-blocklists.git /tmp/hagezi-dns-blocklists
git -C /tmp/hagezi-dns-blocklists sparse-checkout set adblock
python3 -m unittest discover -s tests -v
python3 scripts/scan.py --feed-file ./sample.txt
```

This project uses the Phishing.Database feeds, subject to their terms. The code uses the Python standard library and GitHub Actions. Data from the source is only a preliminary detection signal.
