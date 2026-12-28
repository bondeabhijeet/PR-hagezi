# HaGeZi candidate review workflow (starter)

This repository's GitHub Action checks **Phishing.Database NEW-today**, validates DNS via `dig`, compares domains (plus their CNAME targets) against the **latest** HaGeZi `adblock/*.txt` lists and stages candidates into a **draft pull request to your own repo**. Nothing is submitted to HaGeZi.

## Setup

1. Create a GitHub repository with default branch `main`, and upload all files from this project to its root (including `.github/workflows/review.yml`).
2. Go to **Settings → Actions → General → Workflow permissions**. Allow read/write workflow permissions and **Allow GitHub Actions to create and approve pull requests**. Some organization policies may override this.
3. Go to **Actions → Investigate missing HaGeZi domains → Run workflow** for the first run.
4. It then runs automatically every six hours. When something qualifies, it opens or updates one **draft PR** in **your repository** at branch `automation/domain-review`.
5. Review `reports/review.md`, independently verify the page/network behavior, check the [HaGeZi listseek tool](https://hagezi-mirror.dnsbunker.org/listseek.php), investigate earlier reports, and perform the required multi-day local block test before opening a HaGeZi [Denylist Request issue](https://github.com/hagezi/dns-blocklists/issues/new/choose).
6. Merge the draft PR in your own repository after reviewing it. Its `data/seen.txt` records candidates so the feed won't propose the same hosts repeatedly. Closing and deleting the PR branch without merging will **not** permanently mark those candidates as seen.

## What this starter verifies

- Source: [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), MIT licensed. Feed: `phishing-domains-NEW-today.txt`. It is a source claim, **not independently validated phishing behavior**.
- Input validation and exact hostname normalization; rejects IP addresses and malformed names.
- `dig` queries: A, AAAA and CNAME using **system DNS** and **1.1.1.1**. Requires consistent NOERROR and a publicly routable A/AAAA result. May exclude legitimate active websites on unusual DNS setups; DNS resolution does not prove HTTP availability.
- Clone HaGeZi GitHub repo at a known commit and inspect **all `adblock/*.txt` files**. Exact, parent/wildcard blocking rules and observed CNAME targets are considered. Adblock exceptions are conservatively excluded for review.
- Shared-hosting heuristics flag cloud and user-content domains instead of silently recommending parent-domain blocks.
- Batch up to **150 newly seen domains** and stage at most **20 candidates**; you can change command arguments in the workflow.

## Limitations, by design

- GitHub Actions cron is best-effort, not exact timing. Six-hour cadence works with a new-today feed; temporarily delayed runs can miss data. Extend to a rolling multi-day feed if coverage across outages matters.
- Only HaGeZi **published Adblock files** are checked. This is not a complete listseek equivalence, does not check every separate list format or NRD/DGA lists, and does not guarantee the domain is absent from all tiers at the moment of review.
- Not a browser scanner; there is **no HTTP visitation** of suspicious domains, no screenshot, and no live phishing-content classification. This is deliberate so it cannot execute malware or be tricked into server-side request forgery.
- Doesn't query VirusTotal, URLhaus, issue history, RDAP or WHOIS. Those can be added as enrichment after version one.
- Phishing on `example.org/path` cannot always be safely blocked at the DNS level without blocking legitimate content on `example.org`. Review carefully.
- Feed errors, clone errors and missing `dig` must **fail the action** rather than create false findings.
- In a new repository whose default branch is not `main`, modify the workflow's `base: main` accordingly.

## Run locally

```bash
sudo apt-get install -y dnsutils git
python3 --version
git clone --depth 1 --filter=blob:none --sparse https://github.com/hagezi/dns-blocklists.git /tmp/hagezi-dns-blocklists
git -C /tmp/hagezi-dns-blocklists sparse-checkout set adblock
python3 scripts/scan.py --hagezi-dir /tmp/hagezi-dns-blocklists
```

No Python third-party packages required. Use `--feed-file ./your-domains.txt` to test with a local newline-delimited list.

## Important HaGeZi submission rule

The generated HaGeZi denylist issue draft in `reports/review.md` leaves required confirmations unchecked and the originating website/app unverified. **Do not submit it unchanged.** It uses the field structure from HaGeZi's denylist issue template, but the template requires evidence and several days of local blocking without disruption, which software cannot honestly attest to.

## Licensing and attribution

Threat-source attribution: **Phishing.Database** (MIT), https://github.com/Phishing-Database/Phishing.Database . HaGeZi is GPL-3.0; this workflow only reads the published lists and records brief match evidence. The starter's own code is MIT-licensed (see `LICENSE`). Review all source terms if adding more data feeds.
