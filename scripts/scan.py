#!/usr/bin/env python3
"""Collect new threat-feed domains; DNS-verify; triage HaGeZi adblock coverage.

This tool never visits suspected malicious pages or posts upstream reports.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import ipaddress
import json
import os
import random
import time
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

FEED_URL = "https://phish.co.za/latest/phishing-domains-NEW-today.txt"
ACTIVE_FEED_URL = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)
ADBLOCK = re.compile(r"^(@@)?\|\|([a-z0-9.-]+)\^", re.I)
DNS_STATUS = re.compile(r"status:\s*([A-Z]+)")
DNS_TYPES = {"A", "AAAA", "CNAME"}
SHARED_SUFFIXES = (
    "github.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app",
    "blogspot.com", "wordpress.com", "herokuapp.com", "azurewebsites.net",
    "firebaseapp.com", "web.app", "cloudfront.net", "amazonaws.com",
    "github.com", "google.com", "microsoft.com", "storage.googleapis.com",
    "sites.google.com", "notion.site", "substack.com",
)


def normalize(value: str) -> str | None:
    """Only accept domain names, NOT IPs, URLs or adblock rules."""
    value = value.strip().lower().rstrip(".")
    if not value or value.startswith("#") or not DOMAIN.fullmatch(value):
        return None
    try:
        ipaddress.ip_address(value)
        return None
    except ValueError:
        pass
    if value.endswith(".local") or value.endswith(".internal"):
        return None
    return value


def domains_in_feed(text: str) -> list[str]:
    result = []
    seen: set[str] = set()
    for line in text.splitlines():
        host = normalize(line)
        if host and host not in seen:
            result.append(host)
            seen.add(host)
    return result


def get_feed(url: str, file: str | None) -> list[str]:
    if file:
        raw = Path(file).read_text(encoding="utf-8", errors="replace")
    else:
        req = Request(url, headers={"User-Agent": "hagezi-review-workflow/0.1 (research)"})
        try:
            with urlopen(req, timeout=35) as response:
                content = response.read(15_000_001)
        except HTTPError as exc:
            raise RuntimeError(f"Feed request failed: HTTP {exc.code} at {url}. Check the feed URL or provider status.") from exc
        except URLError as exc:
            raise RuntimeError(f"Feed request failed at {url}: {exc.reason}") from exc
        if len(content) > 15_000_000:
            raise RuntimeError(f"Feed too large to process safely (>15 MB): {url}")
        raw = content.decode("utf-8", errors="replace")
    domains = domains_in_feed(raw)
    if raw.strip() and not domains:
        raise RuntimeError("Feed contained data but no valid hostnames; check format/status instead of silently succeeding")
    return domains


def dns_parse(output: str, returncode: int) -> dict:
    match = DNS_STATUS.search(output)
    status = match.group(1) if match else ("TIMEOUT_OR_ERROR" if returncode else "UNKNOWN")
    answers = []
    for line in output.splitlines():
        if line.startswith(";") or not line.strip():
            continue
        pieces = line.split()
        if len(pieces) < 5:
            continue
        name, _, dns_class, kind, value = pieces[:5]
        if dns_class != "IN" or kind not in DNS_TYPES:
            continue
        answers.append({"type": kind, "value": value.rstrip(".").lower()})
    return {"status": status, "answers": answers}


def dig_lookup(host: str, record_type: str, resolver: str | None) -> dict:
    cmd = ["dig", "+time=2", "+tries=1", "+noall", "+answer", "+comments"]
    if resolver:
        cmd.append("@" + resolver)
    cmd.extend([host, record_type])
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=7, check=False)
        return dns_parse(completed.stdout + "\n" + completed.stderr, completed.returncode)
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "TIMEOUT_OR_ERROR", "answers": []}


def verify_dns(host: str, resolvers: tuple[str | None, ...] = (None, "1.1.1.1")) -> dict:
    checks = {}
    all_records = []
    for resolver in resolvers:
        label = resolver or "system"
        checks[label] = {}
        for record_type in ("A", "AAAA", "CNAME"):
            result = dig_lookup(host, record_type, resolver)
            checks[label][record_type] = result["status"]
            all_records.extend(result["answers"])
    values = sorted({(a["type"], a["value"]) for a in all_records})
    all_statuses = {status for records in checks.values() for status in records.values()}
    public_ip = False
    cname = []
    for kind, value in values:
        if kind in ("A", "AAAA"):
            try:
                public_ip |= ipaddress.ip_address(value).is_global
            except ValueError:
                pass
        if kind == "CNAME":
            candidate = normalize(value)
            if candidate:
                cname.append(candidate)
    # Demand consistency; fail closed when one resolver errors or disagrees.
    # NOERROR with no answer for AAAA or CNAME is normal and not a failure.
    safe = public_ip and all_statuses == {"NOERROR"}
    return {
        "checks": checks, "records": [{"type": a, "value": b} for a, b in values],
        "cname": cname, "public_ip": public_ip, "verified": safe,
    }


def suffixes(host: str):
    parts = host.split(".")
    # Coverage of a subdomain may come from ||parent.example^ .
    for i in range(len(parts) - 1):
        yield ".".join(parts[i:])


def find_coverage(adblock_dir: Path, targets: set[str]) -> tuple[dict[str, list[dict]], int]:
    """Stream every *.txt only once; search exact plus parent rules.

    We do not treat @@ exception rules as block coverage.
    """
    wanted = {suffix for host in targets for suffix in suffixes(host)}
    found: dict[str, list[dict]] = {host: [] for host in targets}
    files = sorted(adblock_dir.glob("*.txt"))
    if not files:
        raise RuntimeError("No HaGeZi adblock .txt files available; cannot check coverage")
    matching_rules: dict[str, list[dict]] = {}
    for f in files:
        with f.open("r", encoding="utf-8", errors="replace") as stream:
            for line_number, line in enumerate(stream, 1):
                stripped = line.strip()
                match = ADBLOCK.match(stripped)
                if match:
                    rule = match.group(2).lower()
                    exception = bool(match.group(1))
                elif (raw := normalize(stripped)) is not None:
                    rule, exception = raw, False
                else:
                    continue
                if rule in wanted:
                    matching_rules.setdefault(rule, []).append({
                        "file": f.name, "line": line_number, "rule": stripped[:220], "exception": exception,
                    })
    for host in targets:
        for suffix in suffixes(host):
            found[host].extend(matching_rules.get(suffix, []))
    return found, len(files)


def shared_host(host: str) -> str | None:
    for suffix in SHARED_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return suffix
    return None


def coverage_status(records: list[dict]) -> str:
    blocks = [entry for entry in records if not entry["exception"]]
    exceptions = [entry for entry in records if entry["exception"]]
    if blocks and exceptions:
        return "ambiguous (block and exception rules)"
    if blocks:
        return "covered"
    if exceptions:
        return "exception present; needs investigation"
    return "not found in scanned adblock files"


def markdown_report(queue: dict[str, dict], commit: str, count: int, feed: str, scanned: int) -> str:
    header = [
        "# HaGeZi domain review queue", "",
        "> Generated candidate inventory, **not a claim of verified phishing** and **not an upstream submission**.",
        "", f"- Feed: `{feed}`", f"- HaGeZi repo commit: `{commit}`", f"- HaGeZi files scanned: `{count}` (only `adblock/*.txt`)",
        f"- DNS: `dig` using system DNS and Cloudflare `1.1.1.1`", f"- New feed names examined in this run: `{scanned}`", "",
        "All entries below had an A/AAAA public-IP response and consistent NOERROR results when first queued. DNS resolution does not prove a website is serving phishing content. Verify independently before submitting to HaGeZi.",
        "", "## Pending review", "",
        "| Hostname | DNS answers (when queued) | Risk note |",
        "| --- | --- | --- |",
    ]
    for domain, record in sorted(queue.items()):
        ips = ", ".join(x["value"] for x in record["dns"]["records"] if x["type"] in ("A", "AAAA"))
        ips = ips.replace("|", "\\|")[:120] or "None"
        note = "Shared hosting: `" + record["shared"] + "`" if record["shared"] else "Independent review required"
        header.append(f"| `{domain}` | `{ips}` | {note} |")
    if not queue:
        header.append("| No pending domains | — | — |")
    header.extend(["", "## What the reviewer still must do", "", 
        "- Confirm the domain is still active and that the page/network behavior supports phishing/scam classification.",
        "- Check HaGeZi [listseek](https://hagezi-mirror.dnsbunker.org/listseek.php) for fresh, all-list and CNAME coverage.",
        "- Search earlier [GitHub issues](https://github.com/hagezi/dns-blocklists/issues), including rejected and allowlisted entries.",
        "- Locally block the exact hostname for several days and confirm no breakage; do not tick this requirement without testing.",
        "- Fill in the website/app that accessed the domain. The feed alone does not establish that field.",
        "- Submit HaGeZi's **Denylist Request issue** only after validating the required form fields. Do not PR generated blocklist files.", "",
        "## Evidence per candidate", "",
    ])
    for domain, record in sorted(queue.items()):
        header.extend([
            f"### `{domain}`", "",
            f"- Source feed(s): {', '.join(record.get('sources', [feed]))} (source claim only).",
            f"- DNS statuses: `{json.dumps(record['dns']['checks'], sort_keys=True)}`",
            f"- DNS records: `{json.dumps(record['dns']['records'])}`",
            f"- CNAME targets: `{', '.join(record['dns']['cname']) or 'none'}`",
            f"- Coverage checked at HaGeZi commit `{commit}`: no unambiguous block-only rule for exact/parent/CNAME in scanned adblock files.",
            f"- Coverage caution: `{'; '.join(record.get('coverage_warnings', [])) or 'none'}`. Exception rules require human verification.",
            f"- Shared-service caution: `{record['shared'] or 'none from starter heuristics'}`.",
            "- Page behavior: **not checked**. Source app: **not known**. Local multi-day blocking: **not checked**.", "",
            "**Issue draft based on HaGeZi's template (incomplete, do not submit yet):**", "",
            "- **Prerequisites:** [ ] Current lists checked. [ ] Blocked locally for several days without disruption.",
            "- **Which blocklist(s) do you use?** Threat Intelligence Feeds (suggested, not confirmed).",
            "- **Category:** Malware/Badware/Phishing/Scam (suggested by feed, not independently validated).",
            f"- **Which domain(s) should be blocked?** `{domain}`",
            "- **Which website or app accesses the domain(s)?** [Must be established by reviewer]",
            f"- **Why should these domain(s) be blocked?** `{domain}` appears in a phishing-domain feed and currently resolves in DNS. More evidence of its actual behavior is needed before submission.",
            "- **Confirmations:** [ ] Prior issues checked. [ ] No current list coverage. [ ] Domain active. [ ] Sufficient behavioral evidence supplied.",
            "- **Terms:** [ ] No sensitive/private or sexually explicit content in report.", "",
        ])
    return "\n".join(header) + "\n"


def classify_coverage(host: str, dns: dict, matches: dict) -> tuple[list[dict], list[str]]:
    """Return blocking evidence and non-blocking/ambiguous matches separately."""
    blocking = []
    cautions = []
    for target in dict.fromkeys([host, *dns.get("cname", [])]):
        entries = matches.get(target, [])
        status = coverage_status(entries)
        if status == "covered":
            blocking.extend(entries)
        elif status != "not found in scanned adblock files":
            details = ", ".join(f"{x['file']}:{x['line']} {x['rule']}" for x in entries[:4])
            cautions.append(f"{target}: {status} ({details})")
    return blocking, cautions


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--feed-url", action="append", help="Repeatable source URL; default uses NEW-today and ACTIVE")
    p.add_argument("--feed-file", default=None, help="Offline newline-delimited domain file")
    p.add_argument("--hagezi-dir", default=os.getenv("HAGEZI_DIR", "/tmp/hagezi-dns-blocklists"))
    p.add_argument("--seen-file", default="data/seen.txt", help="Read-only list of hosts already posted in review issues")
    p.add_argument("--queue-file", default="state/pending.json")
    p.add_argument("--report-file", default="reports/review.md")
    p.add_argument("--max-check", type=int, default=150)
    p.add_argument("--max-queue", type=int, default=20)
    a = p.parse_args()
    if a.max_check <= 0 or a.max_queue <= 0:
        p.error("max-check and max-queue must be positive")

    hagezi = Path(a.hagezi_dir)
    result = subprocess.run(["git", "-C", str(hagezi), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError("Could not verify the HaGeZi clone/commit; refusing to claim coverage")
    commit = result.stdout.strip()
    previous_seen = set(Path(a.seen_file).read_text().splitlines()) if Path(a.seen_file).exists() else set()

    urls = a.feed_url or (["offline-file"] if a.feed_file else [FEED_URL, ACTIVE_FEED_URL])
    feed_sources: dict[str, list[str]] = {}
    successful_feeds = 0
    for i, url in enumerate(urls):
        if i and not a.feed_file:
            time.sleep(10)  # Feed publisher asks clients to space downloads.
        try:
            hostnames = get_feed(url, a.feed_file)
        except (RuntimeError, OSError) as exc:
            print(f"FEED_WARNING source={url} error={exc}", flush=True)
            continue
        successful_feeds += 1
        print(f"FEED_SOURCE={url} HOSTS={len(hostnames)}", flush=True)
        for host in hostnames:
            feed_sources.setdefault(host, []).append(url)
    if not successful_feeds:
        raise RuntimeError("All threat feeds failed; cannot evaluate candidates")

    feed = list(feed_sources)
    unseen = [host for host in feed if host not in previous_seen]
    # Large rolling feeds: rotate the examined sample instead of repeatedly
    # checking the first N names, which could already be covered by HaGeZi.
    random.Random(os.getenv("GITHUB_RUN_ID", "local")).shuffle(unseen)
    incoming = unseen[:a.max_check]
    print(f"FEED_UNIQUE={len(feed)} NOT_PREVIOUSLY_REPORTED={len(unseen)} NEW_TO_CHECK={len(incoming)} SEEN_ISSUES={len(previous_seen)}", flush=True)
    results: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(verify_dns, host): host for host in incoming}
        for future in as_completed(futures):
            results[futures[future]] = future.result()
    active = {d: v for d, v in results.items() if v["verified"]}
    lookup = set(active)
    for dns in active.values():
        lookup.update(dns["cname"])
    matches, count = find_coverage(hagezi / "adblock", lookup)

    queue: dict[str, dict] = {}
    reasons = Counter()
    for host in incoming:
        dns = active.get(host)
        if dns is None:
            reasons["DNS_NOT_VERIFIED"] += 1
            if reasons["DNS_NOT_VERIFIED"] <= 5:
                print(f"SKIP host={host} reason=DNS_NOT_VERIFIED statuses={json.dumps(results[host]['checks'], sort_keys=True)}")
            continue
        blocked, cautions = classify_coverage(host, dns, matches)
        if blocked:
            reasons["ALREADY_BLOCKED"] += 1
            if reasons["ALREADY_BLOCKED"] <= 5:
                rule = blocked[0]
                print(f"SKIP host={host} reason=ALREADY_BLOCKED rule={rule['file']}:{rule['line']}:{rule['rule']}")
            continue
        if len(queue) >= a.max_queue:
            reasons["QUEUE_LIMIT"] += 1
            continue
        if cautions:
            reasons["EXCEPTION_OR_AMBIGUOUS"] += 1
        queue[host] = {
            "dns": dns,
            "shared": shared_host(host),
            "sources": feed_sources[host],
            "coverage_warnings": cautions,
        }
    print(f"FILTER_STATS={json.dumps(dict(sorted(reasons.items())))} eligible={len(queue)}", flush=True)

    if not queue:
        print(f"NO_CANDIDATES checked={len(incoming)} dns_active={len(active)} hagezi_commit={commit} adblock_files={count}")
        return 0

    Path(a.queue_file).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report_file).parent.mkdir(parents=True, exist_ok=True)
    Path(a.queue_file).write_text(json.dumps(queue, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    Path(a.report_file).write_text(markdown_report(queue, commit, count, ", ".join(urls), len(incoming)), encoding="utf-8")
    print(f"REVIEW_QUEUE={len(queue)} dns_active={len(active)} hagezi_commit={commit} adblock_files={count}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
