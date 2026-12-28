# HaGeZi domain review (GitHub Issues)

This scheduled GitHub Actions workflow finds potentially missing phishing domains and creates **review issues in your own repository**, not pull requests and not upstream HaGeZi issues. Nothing is submitted to HaGeZi automatically.

## How it works

Every six hours (or on manual Run workflow):
1. Read domains already posted in previously generated review issues (including closed issues), to avoid repeated proposals.
2. Download two Phishing.Database domain lists: [NEW today](https://phish.co.za/latest/phishing-domains-NEW-today.txt) and [ACTIVE](https://phish.co.za/latest/phishing-domains-ACTIVE.txt). Download them 10 seconds apart as requested by the provider. A source may fail, but all sources failing makes the run fail.
3. Rotate the selection of up to 150 unseen domains for each GitHub Actions run, preventing the first 150 of a large active feed from being checked forever.
4. Run `dig` A, AAAA and CNAME lookups against system DNS and `1.1.1.1`.
5. Scan HaGeZi's adblock, wildcard, RPZ and AdGuard text files at one commit. Check each hostname and observed CNAME through its parents and TLD. Skip blocks, allowlist entries, exceptions and conflicting matches before drafting.
6. Create one review issue here for up to 10 candidates. Each draft uses the fields and unchecked boxes from the root `denylist-request.yml`. Keep this file in version control. An empty queue creates no issue.

The run prints diagnostic counts such as `DNS_NOT_VERIFIED`, `ALREADY_BLOCKED`, and `QUEUE_LIMIT`; the first five rejected domains per category show a sample reason and, for covered domains, an actual file/line/rule.

## Setup

1. Enable GitHub Actions in the repository and grant **Issues: write** to the workflow's `GITHUB_TOKEN` (declared in `.github/workflows/review.yml`). The repository must allow GitHub Issues.
2. Open **Actions → Investigate missing HaGeZi domains → Run workflow**.
3. Review new issues in this repository. Closing an issue marks its candidate domains as previously seen, so future runs do not propose them again.

**You no longer need GitHub Actions permission to create PRs.** No branch, commit, or PR is created by the scan.

## Optional AI drafts

Add `OPENAI_API_KEY` under **Settings → Secrets and variables → Actions → Secrets** or set it in your local environment. This enables automatic, billable OpenAI Responses API calls for eligible candidates only. The workflow allows up to 10 calls per run. Override the default `gpt-4.1-mini` with the Actions variable or environment variable `OPENAI_MODEL`. Remove the key to disable.

Each request sends one hostname, public IP answers, observed aliases, shared-host suffix and recognized public feed URLs with `store: false`. Use only with data suitable for external processing. The model receives no browsing tools. Its assessment appears in the reason field and may be visible publicly in this repository. Verify every claim. Missing credentials or an API error leave manual drafts for the remaining candidates.

## Important limitations

- Feed inclusion + working DNS **does not prove maliciousness**. Do not forward an auto-generated review issue as a completed HaGeZi report.
- Broad TLD rules and modifiers can suppress legitimate candidates. Regex, embedded wildcards, IP lists and client-specific rule precedence are not evaluated fully. Review [HaGeZi listseek](https://hagezi-mirror.dnsbunker.org/listseek.php) to verify all formats, parent rules, CNAMEs, allowlists, and list variants.
- The script does not visit risky pages or run VirusTotal, URLhaus, ThreatFox, RDAP or previous HaGeZi-issue search.
- A domain on shared hosting may be legitimate; the report flags common shared-host suffixes for extra scrutiny.
- HaGeZi's denylist issue template requires details about which website/app contacted the domain and local multiday blocking without breakage. These remain explicitly unverified until you investigate them.
- The Phishing.Database provider rate-limits downloads; avoid increasing schedule frequency without caching.
- The workflow does not persist failed/covered domains. It rotates the sample and avoids re-reporting only domains already included in generated review issues.

## Run locally

```bash
sudo apt-get install -y dnsutils git python3-yaml
git clone --depth 1 --filter=blob:none --sparse https://github.com/hagezi/dns-blocklists.git /tmp/hagezi-dns-blocklists
git -C /tmp/hagezi-dns-blocklists sparse-checkout set adblock wildcard rpz adguard
python3 -m unittest discover -s tests -v
python3 scripts/scan.py --feed-file ./sample.txt
```

This project uses the Phishing.Database feeds, subject to their terms. The code uses Python, PyYAML and GitHub Actions. Data from the source is only a preliminary detection signal.
