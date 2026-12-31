# HaGeZi domain review (GitHub Issues)

This scheduled GitHub Actions workflow finds potentially missing phishing domains and creates **review issues in your own repository**, not pull requests and not upstream HaGeZi issues. Nothing is submitted to HaGeZi automatically.

## How it works

Every three hours (or on manual Run workflow):
1. Read domains already posted in previously generated review issues (including closed issues), to avoid repeated proposals.
2. Download [PhishDestroy primary_content](https://api.destroy.tools/v1/feed/primary_content.txt), and [community_content](https://api.destroy.tools/v1/feed/community_content.txt), plus the public sources below. No keys are required.
3. Sample up to 12,000 unseen names. Filter shared hosts and existing HaGeZi blocks, parent and TLD rules, exceptions and conflicts across adblock, wildcard, RPZ and AdGuard lists.
4. Select up to 600 remaining names for system and Cloudflare DNS verification. Both stages rotate samples and balance source groups.
5. Recheck observed CNAMEs against shared hosting and the same HaGeZi checkout.
6. Validate remaining hosts against their own source and recent page evidence. Build each review draft directly from the evidence and the issue template.
7. Before publishing, check the final hosts, observed CNAMEs and their parents against the [official DNSBunker mirror](https://hagezi-mirror.dnsbunker.org/). The GitHub snapshot can lag by a day. TIF full/medium/mini, Ultimate, Pro++, Pro, Normal, Light and Fake must all download successfully, match their entry counts and be at most ten hours old. Missing or invalid data stops publication. Offline file tests skip this network step.
8. Require a complete [Listseek](https://hagezi-mirror.dnsbunker.org/listseek.php) lookup against every list in the live adblock catalog (currently 58, including NRD and DGA). Check each candidate and observed CNAME, every parent through its registrable root, and a root wildcard using the [Public Suffix List](https://publicsuffix.org/). Any match, including a listed sibling, exception or reported removal, excludes the candidate. Incomplete catalog coverage or lookup failure prevents publication. This deliberately skips some otherwise unrelated hosts. GitHub Actions requires verification less than ten minutes old.
9. Create one review issue here for up to 15 candidates. Each draft uses the fields and unchecked boxes from the root `denylist-request.yml`. Keep this file in version control. An empty queue creates no issue.

Logs distinguish local screening, DNS sampling, validation source and rejection counts. Recent public observations are processed first. PhishDestroy lookups stop after eight minutes or five lookup errors to leave time for the report.

**Before filing upstream**, check every hostname again in [Listseek](https://hagezi-mirror.dnsbunker.org/listseek.php), including older drafts. New builds may have added it since the review. Skip any listed hostname even when the match is outside your selected lists.

## Setup

1. Enable GitHub Actions in the repository and grant **Issues: write** to the workflow's `GITHUB_TOKEN` (declared in `.github/workflows/review.yml`). The repository must allow GitHub Issues.
2. Open **Actions → Investigate missing HaGeZi domains → Run workflow**.
3. Review new issues in this repository. Closing an issue marks its candidate domains as previously seen, so future runs do not propose them again.

**You no longer need GitHub Actions permission to create PRs.** No branch, commit, or PR is created by the scan.

## Source categories

| Source | Handling |
| --- | --- |
| [OpenPhish](https://github.com/openphish/public_feed) | Phishing URLs. Retain the exact HTTP(S) hostname only. |
| [CERT Polska](https://hole.cert.pl/domains/v2/domains.txt) | Fraud warnings. Accept domain names only. |
| [MetaMask](https://github.com/MetaMask/eth-phishing-detect) | Web3 risk. Accept explicit blacklist entries, exclude allowed names and descendants, ignore fuzzy matches. |
| [Phishunt](https://github.com/0xDanielLopez/phishunt-feed) | Rolling phishing snapshot. Use exact hosts rather than collapsed registrable domains. |
| [Phishing Army](https://phishing.army/) | Standard phishing list. Skip comments and invalid names. |
| [Phishing.Database](https://phish.co.za/latest/phishing-domains-ACTIVE.txt) | Active domain list. Require separate recent page evidence. |
| [Scam Sniffer](https://github.com/scamsniffer/scam-database) | Web3 risk. Parse explicit JSON domain entries only. |
| [TweetFeed](https://tweetfeed.live/) | Today's domain indicators tagged #phishing. Exclude URLs, IPs, hashes and unrelated tags. |

The default scan reserves half the sample for random unseen primary entries when available and interleaves these groups with PhishDestroy-only names. Source counts overlap. Each hostname is checked once. Each specialist feed can qualify independently, even if both PhishDestroy feeds fail. After DNS, shared-host and HaGeZi checks, the scanner searches existing public [urlscan observations](https://urlscan.io/docs/search/) in hostname batches. It never submits scans. The latest returned observation must be within six hours, have HTTP 200, an exact submitted and final host, and a nonempty title without known warning indicators. OpenPhish also requires both paths to match a reported path. URL query strings are discarded. Missing observations, quota limits and warning pages can reduce coverage. A host in multiple feeds needs one qualifying evidence route and appears only once.

## PhishDestroy evidence

The [API reference](https://api.destroy.tools/) and [OpenAPI contract](https://api.destroy.tools/openapi.json) describe the following reads.

| Endpoint | Use |
| --- | --- |
| `/v1/check` | Require an exact threat match, active, serving and in the selected serving feed. Save severity, score, flags, listing and liveness dates. |
| `/v1/investigate` | Require the same verdict. Extract brand evidence, registration and hosting context. Keep predictions separately for reviewers. |
| `/v1/intel` | Add available classification, vendor detections, HTTP status, lifecycle, case and URLScan identifiers for the exact host. |

Each draft includes source links and selected observations. The full selected fields are in `state/pending.json` during the run. Related domains, campaign members, raw HTML, screenshot links and generated analyst prose are excluded. A brand match does not identify the referring app. Community-only PhishDestroy entries require two distinct vendor detections. A missing record skips the affected candidate. Oversized reports defer trailing candidates without marking them seen.

An offline file or unrecognized custom feed bypasses provider lookups. DNS checks still run. To use the default source locally, run `python3 scripts/scan.py` after checkout below.

## Important limitations

- Feed inclusion + working DNS **does not prove maliciousness**. Do not forward an auto-generated review issue as a completed HaGeZi report.
- Broad TLD rules and modifiers can suppress legitimate candidates. Regex, embedded wildcards, IP lists and client-specific rule precedence are not evaluated fully. Review [HaGeZi listseek](https://hagezi-mirror.dnsbunker.org/listseek.php) to verify all formats, parent rules, CNAMEs, allowlists, and list variants.
- The script does not visit risky pages or run VirusTotal, URLhaus, ThreatFox, RDAP or previous HaGeZi-issue search.
- Known shared-host suffixes (including Workers and Pages) are excluded on both hostnames and CNAMEs. The default workflow also skips provider-flagged platforms, missing records, takedowns, and missing or warning-like page titles.
- PhishDestroy must report serving content within six hours and an alive HTTP 200 observation within 24 hours. These conservative thresholds may omit valid candidates. Stored titles can be stale. Before submitting, confirm actual content in a recent isolated scan. Never bypass a provider warning. Custom feeds do not include PhishDestroy checks.
- HaGeZi's denylist issue template requires details about which website/app contacted the domain and local multiday blocking without breakage. These remain explicitly unverified until you investigate them.
- The workflow does not persist failed/covered domains. It rotates the sample and avoids re-reporting only domains already included in generated review issues.

## Run locally

```bash
sudo apt-get install -y dnsutils git python3-yaml
git clone --depth 1 --filter=blob:none --sparse https://github.com/hagezi/dns-blocklists.git /tmp/hagezi-dns-blocklists
git -C /tmp/hagezi-dns-blocklists sparse-checkout set adblock wildcard rpz adguard
python3 -m unittest discover -s tests -v
python3 scripts/scan.py --feed-file ./sample.txt
```

The code uses Python, PyYAML and GitHub Actions. Data from the source is only a preliminary detection signal.
