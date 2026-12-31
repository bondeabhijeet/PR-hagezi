#!/usr/bin/env python3
"""Collect new threat-feed domains; DNS-verify; triage HaGeZi adblock coverage.

This tool never visits suspected malicious pages or posts upstream reports.
"""
from __future__ import annotations

import argparse
import csv
import yaml
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit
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

if __package__:
    from . import destroy, observations, mirror, listseek
else:
    import destroy, observations, mirror, listseek

FEED_URL = destroy.FEED
COMMUNITY = destroy.BASE + "/feed/community_content.txt"
OPENPHISH = "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt"
CERT_PL = "https://hole.cert.pl/domains/v2/domains.txt"
METAMASK = "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json"
PHISHUNT = "https://raw.githubusercontent.com/0xDanielLopez/phishunt-feed/main/feed.txt"
ARMY = "https://phishing.army/download/phishing_army_blocklist.txt"
DATABASE = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
SCAMSNIFFER = "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json"
TWEETFEED = "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv"
CATEGORIES = {OPENPHISH: "OpenPhish (phishing URL)", CERT_PL: "CERT Polska (fraud warning)",
              METAMASK: "MetaMask (Web3 phishing risk)",
              PHISHUNT: "Phishunt (recent phishing suspicion)", ARMY: "Phishing Army (phishing)",
              DATABASE: "Phishing.Database (active phishing list)",
              SCAMSNIFFER: "Scam Sniffer (Web3 scam risk)", TWEETFEED: "TweetFeed (reported phishing)"}
DEFAULT_FEEDS = [FEED_URL, COMMUNITY, *CATEGORIES]
DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)
LIST_DIRS = ("adblock", "wildcard", "rpz", "adguard")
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


def parse_source(url, raw, paths=None):
    if url == SCAMSNIFFER:
        names = json.loads(raw)
        if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
            raise ValueError("Expected Scam Sniffer domain array")
        return domains_in_feed("\n".join(names))
    if url == TWEETFEED:
        # Keep explicitly tagged domain indicators only. Never ingest handles, links or file hashes.
        try:
            return domains_in_feed("\n".join(row[3] for row in csv.reader(raw.splitlines())
                if len(row) == 6 and row[2] == "domain" and "#phishing" in row[4].lower().split()))
        except csv.Error as exc:
            raise ValueError("Malformed TweetFeed CSV") from exc
    if url in (OPENPHISH, PHISHUNT):
        hosts = []
        for line in raw.splitlines():
            if url == PHISHUNT and normalize(line):
                hosts.append(line)
                continue
            try:
                parsed = urlsplit(line.strip())
                if parsed.scheme in ("http", "https") and parsed.hostname and parsed.username is None:
                    parsed.port  # Reject malformed ports.
                    hosts.append(parsed.hostname)
                    if paths is not None and url == OPENPHISH:
                        paths.setdefault(normalize(parsed.hostname), set()).add(parsed.path or "/")
            except ValueError:
                continue
        return domains_in_feed("\n".join(hosts))
    if url == METAMASK:
        config = json.loads(raw)
        if not isinstance(config, dict) or any(
                not isinstance(config.get(key), list) or not all(isinstance(x, str) for x in config[key])
                for key in ("blacklist", "whitelist")):
            raise ValueError("Invalid MetaMask feed")
        allowed = set(domains_in_feed("\n".join(config["whitelist"])))
        return [host for host in domains_in_feed("\n".join(config["blacklist"]))
                if not any(parent in allowed for parent in suffixes(host))]
    return domains_in_feed(raw)


def sample_sources(sources, seen, limit, seed):
    """Interleave source groups so large feeds cannot crowd out smaller ones."""
    rng = random.Random(seed)
    primary = [host for host, urls in sources.items() if host not in seen and FEED_URL in urls]
    reserved = set(rng.sample(primary, min(len(primary), limit // 2)))
    groups = {}
    for host, urls in sources.items():
        if host in seen:
            continue
        group = next((url for url in CATEGORIES if url in urls), urls[0])
        if host in reserved:
            group = "reserved"
        groups.setdefault(group, []).append(host)
    for group in groups.values():
        rng.shuffle(group)
    primary_slots = groups.pop("reserved", [])
    if FEED_URL in groups:
        groups[FEED_URL] = groups.pop(FEED_URL)
    result = []
    while len(result) < limit and any(groups.values()):
        for group in groups.values():
            if group:
                result.append(group.pop())
                if primary_slots and len(result) < limit:
                    result.append(primary_slots.pop())
                if len(result) == limit:
                    break
    return result + primary_slots


def get_feed(url: str, file: str | None, paths=None) -> list[str]:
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
    domains = domains_in_feed(raw) if file else parse_source(url, raw, paths)
    if not domains and not file and url != TWEETFEED:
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
    for i in range(len(parts)):
        yield ".".join(parts[i:])


def find_coverage(root: Path, targets: set[str]) -> tuple[dict[str, list[dict]], int]:
    """Stream a list directory or a complete multi-format checkout."""
    wanted = {suffix for host in targets for suffix in suffixes(host)}
    files = sorted(root.rglob("*.txt"))
    scanned = 0
    matching_rules: dict[str, list[dict]] = {}
    for f in files:
        allow = "whitelist" in f.name or "-allow" in f.name
        rpz = f.parent.name == "rpz"
        if not f.stat().st_size:
            path = f.relative_to(root.parent).as_posix()
            size = subprocess.run(
                ["git", "-C", str(root.parent), "cat-file", "-s", f"HEAD:{path}"],
                capture_output=True, text=True,
            )
            if size.returncode or size.stdout.strip() != "0":
                raise RuntimeError(f"Unexpected empty list: {f}")
            print(f"LIST_SKIP upstream_empty={path}")
            continue
        scanned += 1
        with f.open(encoding="utf-8-sig") as stream:
            for number, line in enumerate(stream, 1):
                raw = line.strip().lower()
                if not raw or raw[0] in "!#;[$":
                    continue
                if rpz:
                    fields = raw.split()
                    if "cname" not in fields:
                        continue
                    rule = fields[0]
                else:
                    rule = raw.removeprefix("@@").removeprefix("||").partition("^")[0]
                wildcard = rule.startswith("*.")
                rule = rule.removeprefix("*.").rstrip(".")
                if rule in wanted:
                    matching_rules.setdefault(rule, []).append({
                        "file": f.relative_to(root).as_posix(), "line": number,
                        "rule": raw[:220], "subdomains_only": wildcard,
                        "exception": allow or raw.startswith("@@") or "rpz-passthru" in raw,
                    })
    if not scanned:
        raise RuntimeError(f"No nonempty HaGeZi lists available in {root}")
    found = {host: [entry for suffix in suffixes(host)
                    for entry in matching_rules.get(suffix, [])
                    if suffix != host or not entry["subdomains_only"]]
             for host in targets}
    return found, scanned


def scan_checkout(root: Path, targets: set[str]):
    combined = {host: [] for host in targets}
    count = 0
    for directory in LIST_DIRS:
        matches, size = find_coverage(root / directory, targets)
        count += size
        for host, entries in matches.items():
            for entry in entries:
                entry["file"] = directory + "/" + entry["file"]
            combined[host].extend(entries)
    return combined, count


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


def issue_draft(domain: str, record: dict) -> list[str]:
    template = Path(__file__).resolve().parents[1] / "denylist-request.yml"
    form = yaml.safe_load(template.read_text(encoding="utf-8"))
    lines = [f"#### {form['name']} — incomplete, verify before submission", ""]
    fields = {
        "blocklists": "Reviewer must select the lists actually used.",
        "category": "Malware/Badware/Phishing/Scam (provisional, verify)",
        "domains": f"```yaml\n{domain}\n```",
        "source": "Unknown. Identify the website or app that contacted this host.",
        "reason": "The hostname appeared in a feed and resolved publicly at scan time. "
                  "Behavioral evidence is still required.",
    }
    if record.get("phishdestroy"):
        listing = record["phishdestroy"]["listing"]
        fields["reason"] = (f"PhishDestroy lists {domain} in its {record.get('tier', 'primary')} feed and reports it serving "
                            f"content (checked {str(listing.get('liveness_checked_at', 'time unknown')).replace(chr(96), chr(39))}). "
                            "A successful response can still be a warning page. Verify the actual content before submission.")
    if record.get("observation"):
        obs = record["observation"]
        fields["reason"] = (f"{obs['source']} lists {domain}. A public urlscan observation at "
                            f"{obs['observed']} recorded HTTP 200 on the same host. "
                            f"{obs['review']} Confirm the behavior before submitting.")
    for field in form["body"]:
        if field["type"] == "markdown":
            continue
        attrs = field["attributes"]
        lines.extend([f"**{attrs['label']}**", ""])
        if field["type"] == "checkboxes":
            lines.extend(f"- [ ] {opt['label']}" for opt in attrs["options"])
        else:
            lines.append(fields[field["id"]])
        lines.append("")
    return lines


def markdown_report(queue: dict[str, dict], commit: str, count: int, feed: str, scanned: int) -> str:
    header = [
        "# HaGeZi domain review queue", "",
        "> Generated candidate inventory, **not a claim of verified phishing** and **not an upstream submission**.",
        "", f"- Feed: `{feed}`", f"- HaGeZi repo commit: `{commit}`", f"- HaGeZi files scanned: `{count}` (adblock, wildcard, RPZ and AdGuard)",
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
        "- **Before reporting**, inspect a recent isolated scan of the exact host. Confirm the phishing content itself is reachable. Skip warnings, takedowns, parking pages and uncertain results. Never bypass a warning.",
        "- Check HaGeZi [listseek](https://hagezi-mirror.dnsbunker.org/listseek.php) for fresh, all-list and CNAME coverage.",
        "- Search earlier [GitHub issues](https://github.com/hagezi/dns-blocklists/issues), including rejected and allowlisted entries.",
        "- Locally block the exact hostname for several days and confirm no breakage; do not tick this requirement without testing.",
        "- Fill in the website/app that accessed the domain. The feed alone does not establish that field.",
        "- Submit HaGeZi's **Denylist Request issue** only after validating the required form fields. Do not PR generated blocklist files.", "",
        "## Evidence per candidate", "",
    ])
    for domain, record in sorted(queue.items()):
        categories = [CATEGORIES[url] for url in record.get("sources", []) if url in CATEGORIES]
        header.extend([
            f"### `{domain}`", "",
            f"- Source category: {', '.join(categories) or 'General threat feed'} (verify independently).",
            f"- Source feed(s): {', '.join(record.get('sources', [feed]))} (source claim only).",
            f"- DNS statuses: `{json.dumps(record['dns']['checks'], sort_keys=True)}`",
            f"- DNS records: `{json.dumps(record['dns']['records'])}`",
            f"- CNAME targets: `{', '.join(record['dns']['cname']) or 'none'}`",
            f"- Coverage checked at HaGeZi commit `{commit}`: no recognized hostname, parent, TLD or observed CNAME match in scanned files.",
            f"- Coverage caution: `{'; '.join(record.get('coverage_warnings', [])) or 'none'}`. Exception rules require human verification.",
            f"- Shared-service caution: `{record['shared'] or 'none from starter heuristics'}`.",
            "- Page behavior: **not checked**. Source app: **not known**. Local multi-day blocking: **not checked**.", "",
        ])
        if record.get("phishdestroy"):
            header.extend(destroy.render(domain, record["phishdestroy"]))
        if record.get("observation"):
            obs = record["observation"]
            header.extend([f"- [Public urlscan record](https://urlscan.io/result/{obs['id']}/) "
                           f"from {obs['observed']} · HTTP 200 · {obs['source']}", ""])
        header.extend(issue_draft(domain, record))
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


def external_evidence(host, sources, observation, paths):
    instructions = {
        OPENPHISH: "The reported path matched. Check for impersonation or credential collection.",
        PHISHUNT: "Verify the suspected impersonation against the recent detection.",
        ARMY: "Confirm the phishing report and check for a provider warning.",
        DATABASE: "Confirm the reported phishing behavior is still present on this exact host.",
        SCAMSNIFFER: "Check for deceptive Web3 transactions without signing or connecting a wallet.",
        TWEETFEED: "A social report alone is insufficient. Independently verify the phishing claim.",
        CERT_PL: "Check the reported fraud warning against the actual offer or payment flow.",
        METAMASK: "Verify the wallet or Web3 impersonation claim without connecting a wallet.",
    }
    for source in CATEGORIES:
        if source not in sources:
            continue
        required = paths.get(host, set()) if source == OPENPHISH else None
        result = observations.validate(host, observation, destroy.WARNING, required)
        if result:
            return dict(result, source=CATEGORIES[source], review=instructions[source])
        if source == OPENPHISH:
            # An overlapping domain-only listing cannot substantiate a different URL path.
            return None
    return None


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--feed-url", action="append", help="Repeatable source URL; overrides the default multi-source scan")
    p.add_argument("--feed-file", default=None, help="Offline newline-delimited domain file")
    p.add_argument("--hagezi-dir", default=os.getenv("HAGEZI_DIR", "/tmp/hagezi-dns-blocklists"))
    p.add_argument("--seen-file", default="data/seen.txt", help="Read-only list of hosts already posted in review issues")
    p.add_argument("--queue-file", default="state/pending.json")
    p.add_argument("--report-file", default="reports/review.md")
    p.add_argument("--max-check", type=int, default=300)
    p.add_argument("--max-queue", type=int, default=10)
    a = p.parse_args()
    if a.max_check <= 0 or a.max_queue <= 0:
        p.error("max-check and max-queue must be positive")

    hagezi = Path(a.hagezi_dir)
    result = subprocess.run(["git", "-C", str(hagezi), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError("Could not verify the HaGeZi clone/commit; refusing to claim coverage")
    commit = result.stdout.strip()
    manifest = subprocess.run(
        ["git", "-C", str(hagezi), "ls-tree", "-r", "--name-only", "HEAD", "--", *LIST_DIRS],
        capture_output=True, text=True, check=True,
    )
    for path in manifest.stdout.splitlines():
        if path.endswith(".txt") and not (hagezi / path).is_file():
            raise RuntimeError(f"Missing HaGeZi list: {path}")
    previous_seen = set(Path(a.seen_file).read_text().splitlines()) if Path(a.seen_file).exists() else set()

    urls = a.feed_url or (["offline-file"] if a.feed_file else DEFAULT_FEEDS)
    feed_sources: dict[str, list[str]] = {}
    paths = {}
    successful_feeds = 0
    for i, url in enumerate(urls):
        if i and a.feed_url and not a.feed_file:
            time.sleep(10)  # Feed publisher asks clients to space downloads.
        try:
            hostnames = get_feed(url, a.feed_file, paths)
        except (RuntimeError, OSError, ValueError) as exc:
            print(f"FEED_WARNING source={url} error={exc}", flush=True)
            continue
        successful_feeds += 1
        print(f"FEED_SOURCE={url} HOSTS={len(hostnames)}", flush=True)
        for host in hostnames:
            feed_sources.setdefault(host, []).append(url)
    if not successful_feeds or not feed_sources and not a.feed_file:
        raise RuntimeError("All threat feeds failed; cannot evaluate candidates")

    feed = list(feed_sources)
    unseen = set(feed) - previous_seen
    seed = os.getenv("GITHUB_RUN_ID", "local")
    # Check a larger pool locally before spending DNS and provider requests.
    pool_hosts = sample_sources(feed_sources, previous_seen, a.max_check * 20, seed)
    matches, count = scan_checkout(hagezi, set(pool_hosts))
    reasons = Counter()
    remaining = {}
    for host in pool_hosts:
        if shared_host(host):
            reasons["SHARED_HOST"] += 1
        elif matches.get(host):
            blocked, _ = classify_coverage(host, {}, matches)
            reasons["ALREADY_BLOCKED" if blocked else "EXCEPTION_OR_AMBIGUOUS"] += 1
        else:
            remaining[host] = feed_sources[host]
    incoming = sample_sources(remaining, set(), a.max_check, seed)
    print(f"LOCAL_SCREEN={len(pool_hosts)} AFTER_SCREEN={len(remaining)} DNS_SAMPLE={len(incoming)}")
    print("SAMPLED_BY_SOURCE", {url: sum(url in feed_sources[h] for h in incoming) for url in urls})
    print(f"FEED_UNIQUE={len(feed)} NOT_PREVIOUSLY_REPORTED={len(unseen)} NEW_TO_CHECK={len(incoming)} SEEN_ISSUES={len(previous_seen)}", flush=True)
    results: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {pool.submit(verify_dns, host): host for host in incoming}
        for future in as_completed(futures):
            results[futures[future]] = future.result()
    active = {d: v for d, v in results.items() if v["verified"]}
    lookup = set()
    for dns in active.values():
        lookup.update(dns["cname"])
    if lookup:
        matches, _ = scan_checkout(hagezi, lookup)
    else:
        matches = {}

    queue: dict[str, dict] = {}
    eligible = []
    for host in incoming:
        dns = active.get(host)
        if dns is None:
            reasons["DNS_NOT_VERIFIED"] += 1
            if reasons["DNS_NOT_VERIFIED"] <= 5:
                print(f"SKIP host={host} reason=DNS_NOT_VERIFIED statuses={json.dumps(results[host]['checks'], sort_keys=True)}")
            continue
        if any(shared_host(name) for name in [host, *dns["cname"]]):
            reasons["SHARED_HOST"] += 1
            continue
        blocked, cautions = classify_coverage(host, dns, matches)
        if blocked:
            reasons["ALREADY_BLOCKED"] += 1
            if reasons["ALREADY_BLOCKED"] <= 5:
                rule = blocked[0]
                print(f"SKIP host={host} reason=ALREADY_BLOCKED rule={rule['file']}:{rule['line']}:{rule['rule']}")
            continue
        if cautions:
            reasons["EXCEPTION_OR_AMBIGUOUS"] += 1
            if reasons["EXCEPTION_OR_AMBIGUOUS"] <= 5:
                print(f"SKIP host={host} reason={cautions[0]}")
            continue
        eligible.append(host)

    external = [host for host in eligible if any(url in CATEGORIES for url in feed_sources[host])]
    scans = observations.lookup(external) if external and not a.feed_file else {}
    # Prefer recently observed pages and avoid starving independent feeds during API failures.
    eligible.sort(key=lambda host: host not in scans)
    evidence_deadline = time.monotonic() + 480
    for host in eligible:
        dns = active[host]
        cautions = []
        links = feed_sources[host]
        observation = external_evidence(host, links, scans.get(host), paths)
        use_destroy = not a.feed_file and not observation and (FEED_URL in links or COMMUNITY in links)
        if not a.feed_file and not observation and not use_destroy and host in external:
            reasons["NO_RECENT_CATEGORY_EVIDENCE"] += 1
            continue
        if len(queue) >= a.max_queue:
            reasons["QUEUE_LIMIT"] += 1
            continue
        if use_destroy:
            if time.monotonic() > evidence_deadline or reasons["LOOKUP_ERROR"] >= 5:
                reasons["PROVIDER_BUDGET"] += 1
                continue
            try:
                tier = "community" if COMMUNITY in feed_sources[host] and FEED_URL not in feed_sources[host] else "primary"
                evidence = destroy.collect(host, tier)
            except destroy.DomainMismatch:
                reasons["DOMAIN_MISMATCH"] += 1
                continue
            except (OSError, ValueError) as exc:
                if isinstance(exc, HTTPError) and exc.code in (404, 410):
                    reasons["NO_CURRENT_RECORD"] += 1
                    continue
                print(f"PhishDestroy lookup failed for {host}: {exc}")
                reasons["LOOKUP_ERROR"] += 1
                continue
            if not evidence:
                reasons["UNCONFIRMED_OR_PARENT"] += 1
                continue
            reason = destroy.exclusion(evidence)
            if reason:
                reasons[reason] += 1
                continue
        queue[host] = {
            "dns": dns,
            "shared": shared_host(host),
            "sources": feed_sources[host],
            "coverage_warnings": cautions,
        }
        if observation:
            queue[host]["observation"] = observation
        if use_destroy:
            queue[host]["phishdestroy"] = evidence
            queue[host]["tier"] = tier
    mirror_note = ""
    if queue and not a.feed_file:
        before = len(queue)
        oldest = mirror.filter_queue(queue)
        reasons["MIRROR_MATCH"] = before - len(queue)
        mirror_note = (f"> **Recheck before filing.** Screened against {len(mirror.LISTS)} DNSBunker lists "
                       f"(oldest build {oldest:%Y-%m-%d %H:%M UTC}). "
                       "[Check all names in Listseek again](https://hagezi-mirror.dnsbunker.org/listseek.php). "
                       "Skip any listed name, even if your own filter does not include it.\n\n")
    if queue and not a.feed_file:
        before = len(queue)
        total, checked = listseek.filter_queue(queue)
        reasons["LISTSEEK"] = before - len(queue)
        mirror_note += (f"> Listseek checked {total} lists at {checked}, including NRD and DGA. "
                        "Exact names, parent domains, root wildcards and observed aliases were checked.\n\n")
    print("VALIDATED_BY", dict(Counter(r.get("observation", {}).get("source", r.get("tier", "custom"))
                                       for r in queue.values())))
    print(f"FILTER_STATS={json.dumps(dict(sorted(reasons.items())))} eligible={len(queue)}", flush=True)

    Path(a.queue_file).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report_file).parent.mkdir(parents=True, exist_ok=True)
    report = mirror_note + markdown_report(queue, commit, count, ", ".join(urls), len(incoming))
    # Reserve space for the Actions deduplication marker and UTF-16 characters.
    while len(report.encode("utf-16-le")) // 2 + sum(len(h) + 1 for h in queue) > 63500:
        if len(queue) <= 1:
            raise RuntimeError("Review report exceeds issue body limit")
        queue.popitem()
        report = mirror_note + markdown_report(queue, commit, count, ", ".join(urls), len(incoming))
    Path(a.queue_file).write_text(json.dumps(queue, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    Path(a.report_file).write_text(report, encoding="utf-8")
    print(f"REVIEW_QUEUE={len(queue)} dns_active={len(active)} hagezi_commit={commit} list_files={count}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
