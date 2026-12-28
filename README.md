# HaGeZi domain review (GitHub Issues)

This scheduled GitHub Actions workflow finds potentially missing phishing domains and creates **review issues in your own repository**, not pull requests and not upstream HaGeZi issues. Nothing is submitted to HaGeZi automatically.

## How it works

Every six hours (or on manual Run workflow):
1. Read domains already posted in previously generated review issues (including closed issues), to avoid repeated proposals.
2. Download [PhishDestroy primary_content](https://api.destroy.tools/v1/feed/primary_content.txt), the curated subset reported as serving content. No PhishDestroy key is required.
3. Rotate the selection of up to 150 unseen domains for each GitHub Actions run, preventing the first 150 of a large active feed from being checked forever.
4. Run `dig` A, AAAA and CNAME lookups against system DNS and `1.1.1.1`.
5. Scan HaGeZi's adblock, wildcard, RPZ and AdGuard text files at one commit. Check each hostname and observed CNAME through its parents and TLD. Skip blocks, allowlist entries, exceptions and conflicting matches before drafting.
6. Retrieve PhishDestroy evidence for remaining candidates. Gemini only drafts the reason after filtering.
7. Create one review issue here for up to 10 candidates. Each draft uses the fields and unchecked boxes from the root `denylist-request.yml`. Keep this file in version control. An empty queue creates no issue.

The run prints diagnostic counts such as `DNS_NOT_VERIFIED`, `ALREADY_BLOCKED`, and `QUEUE_LIMIT`; the first five rejected domains per category show a sample reason and, for covered domains, an actual file/line/rule.

## Setup

1. Enable GitHub Actions in the repository and grant **Issues: write** to the workflow's `GITHUB_TOKEN` (declared in `.github/workflows/review.yml`). The repository must allow GitHub Issues.
2. Open **Actions → Investigate missing HaGeZi domains → Run workflow**.
3. Review new issues in this repository. Closing an issue marks its candidate domains as previously seen, so future runs do not propose them again.

**You no longer need GitHub Actions permission to create PRs.** No branch, commit, or PR is created by the scan.

## PhishDestroy evidence

The [API reference](https://api.destroy.tools/) and [OpenAPI contract](https://api.destroy.tools/openapi.json) describe the following reads.

| Endpoint | Use |
| --- | --- |
| `/v1/check` | Require an exact threat match, active, serving and in primary_content. Save severity, score, flags, listing and liveness dates. |
| `/v1/investigate` | Require the same verdict. Extract brand evidence, registration and hosting context. Keep predictions separately for reviewers. |
| `/v1/intel` | Add available classification, vendor detections, HTTP status, lifecycle, case and URLScan identifiers for the exact host. |

Each draft includes source links and selected observations. The full selected fields are in `state/pending.json` during the run. Related domains, campaign members, raw HTML, screenshot links and generated analyst prose are excluded. A brand match does not identify the referring app. On API failure the scanner stops lookups and uses only completed candidates, failing the run if none completed. Oversized reports defer trailing candidates without marking them seen.

An offline file or custom feed bypasses PhishDestroy lookups. DNS and configured Gemini calls still run. To use the default source locally, run `python3 scripts/scan.py` after checkout below.

## Optional AI drafts

Create keys in [Google AI Studio](https://aistudio.google.com/apikey). In GitHub go to **Settings → Secrets and variables → Actions → New repository secret**. Name it `GEMINI_API_KEYS`. Paste one key per line in priority order. Commas and semicolons also work. Locally use the same environment variable or `GEMINI_API_KEY` for one key. Never commit keys.

Each run sends up to ten candidates together in one Gemini request. A key failure retries the whole batch with the next distinct key. No per-domain calls are made. The default is `gemini-4-carbon` with high thinking and Google Search. The optional `GEMINI_MODEL` override must support these features and JSON output. Model usage and individual search queries can incur charges.

Select **Run workflow → Test Gemini** for a two-domain synthetic diagnostic without issue creation. The scanner requires reported search activity and a complete one-to-one mapping of drafts to hosts. Search metadata is batch-wide and cannot prove that every domain had an independent hit. If validation fails, the review uses manual drafts.

[Google quotas apply per project](https://ai.google.dev/gemini-api/docs/rate-limits). Use authorized projects within their limits. Put free projects first if preferred. Paid fallback can incur charges automatically, including on subsequent domains. Omit paid keys to prevent this. Review [Google's data terms](https://ai.google.dev/gemini-api/terms) before mixing tiers.

Each request sends hostnames, public IP answers, observed aliases, shared-host suffix and selected PhishDestroy evidence excluding predictions. Google Search can receive queries about these hosts. Its draft appears in the reason field and may be visible publicly in this repository. Verify every claim.

## Important limitations

- Feed inclusion + working DNS **does not prove maliciousness**. Do not forward an auto-generated review issue as a completed HaGeZi report.
- Broad TLD rules and modifiers can suppress legitimate candidates. Regex, embedded wildcards, IP lists and client-specific rule precedence are not evaluated fully. Review [HaGeZi listseek](https://hagezi-mirror.dnsbunker.org/listseek.php) to verify all formats, parent rules, CNAMEs, allowlists, and list variants.
- The script does not visit risky pages or run VirusTotal, URLhaus, ThreatFox, RDAP or previous HaGeZi-issue search.
- A domain on shared hosting may be legitimate; the report flags common shared-host suffixes for extra scrutiny.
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
