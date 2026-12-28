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
from pathlib import Path
import re
import subprocess
import sys
from urllib.request import Request, urlopen

FEED_URL = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-NEW-today.txt"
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
        with urlopen(req, timeout=35) as response:
            raw = response.read(5_000_000).decode("utf-8", errors="replace")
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
            f"- Source: [Phishing.Database feed]({feed}) (source claim only).",
            f"- DNS statuses: `{json.dumps(record['dns']['checks'], sort_keys=True)}`",
            f"- DNS records: `{json.dumps(record['dns']['records'])}`",
            f"- CNAME targets: `{', '.join(record['dns']['cname']) or 'none'}`",
            f"- Coverage checked at HaGeZi commit `{commit}`: no matching blocking rule for exact/parent/CNAME in adblock files when queued.",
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


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--feed-url", default=FEED_URL)
    p.add_argument("--feed-file", default=None, help="For unit testing/local offline use")
    p.add_argument("--hagezi-dir", default=os.getenv("HAGEZI_DIR", "/tmp/hagezi-dns-blocklists"))
    p.add_argument("--prior-queue", default=None)
    p.add_argument("--seen-file", default="data/seen.txt")
    p.add_argument("--queue-file", default="state/pending.json")
    p.add_argument("--report-file", default="reports/review.md")
    p.add_argument("--max-check", type=int, default=150)
    p.add_argument("--max-queue", type=int, default=20)
    a = p.parse_args()

    hagezi = Path(a.hagezi_dir)
    result = subprocess.run(["git", "-C", str(hagezi), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError("Could not verify the HaGeZi clone/commit; refusing to claim coverage")
    commit = result.stdout.strip()
    previous_seen = set(Path(a.seen_file).read_text().splitlines()) if Path(a.seen_file).exists() else set()
    prior: dict = {}
    if a.prior_queue and Path(a.prior_queue).exists():
        prior = json.loads(Path(a.prior_queue).read_text(encoding="utf-8"))

    feed = get_feed(a.feed_url, a.feed_file)
    incoming = [item for item in feed if item not in previous_seen and item not in prior][:a.max_check]
    # Keep prior open-PR candidates. Re-evaluate coverage so we do not report
    # entries that HaGeZi added since the PR was first opened.
    print(f"FEED={len(feed)} NEW_TO_CHECK={len(incoming)} PRIOR_QUEUE={len(prior)}", flush=True)
    results: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(verify_dns, host): host for host in incoming}
        for fut in as_completed(futs):
            host = futs[fut]
            results[host] = fut.result()
    active = {d: v for d, v in results.items() if v["verified"]}
    lookup = set(active) | set(prior)
    for d in active:
        lookup.update(active[d]["cname"])
    for d, rec in prior.items():
        lookup.update(rec.get("dns", {}).get("cname", []))
    matches, count = find_coverage(hagezi / "adblock", lookup)

    def is_covered(host: str, dns: dict) -> bool:
        return any(coverage_status(matches.get(item, [])) != "not found in scanned adblock files" for item in [host, *dns.get("cname", [])])

    queue = {d: rec for d, rec in prior.items() if not is_covered(d, rec["dns"])}
    for host in incoming:
        dns = active.get(host)
        if not dns or is_covered(host, dns) or host in queue:
            continue
        if len(queue) >= a.max_queue:
            break
        queue[host] = {"dns": dns, "shared": shared_host(host), "source": a.feed_url}

    # Never modify persistent files when nothing new qualifies and no PR queue exists.
    # This prevents opening PRs consisting only of empty results.
    if not queue and not prior:
        print(f"NO_CANDIDATES. checked={len(incoming)} dns_active={len(active)} hagezi_commit={commit} adblock_files={count}")
        return 0

    now_seen = previous_seen | set(queue)
    Path(a.seen_file).parent.mkdir(parents=True, exist_ok=True)
    Path(a.queue_file).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report_file).parent.mkdir(parents=True, exist_ok=True)
    Path(a.seen_file).write_text("\n".join(sorted(now_seen)) + ("\n" if now_seen else ""), encoding="utf-8")
    Path(a.queue_file).write_text(json.dumps(queue, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    Path(a.report_file).write_text(markdown_report(queue, commit, count, a.feed_url, len(incoming)), encoding="utf-8")
    print(f"REVIEW_QUEUE={len(queue)} dns_active={len(active)} hagezi_commit={commit} adblock_files={count}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
