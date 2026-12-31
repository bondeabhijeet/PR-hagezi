"""Check the official, faster HaGeZi mirror immediately before building drafts."""
from datetime import datetime, timedelta, timezone
import re
from urllib.request import Request, urlopen

BASE = "https://hagezi-mirror.dnsbunker.org/adblock/"
LISTS = ("tif", "tif.medium", "tif.mini", "ultimate", "pro.plus", "pro", "multi", "light", "fake")


def parse(name, content, wanted, now):
    lines = content.decode("utf-8-sig").splitlines()
    header = "\n".join(lines[:30])
    date = re.search(r"^! Last modified: (.+ UTC)$", header, re.M)
    count = re.search(r"^! Number of entries: (\d+)$", header, re.M)
    if not date or not count or not int(count[1]):
        raise RuntimeError(f"Invalid mirror header: {name}")
    stamp = datetime.strptime(date[1], "%d %b %Y %H:%M UTC").replace(tzinfo=timezone.utc)
    if not timedelta(minutes=-5) <= now - stamp <= timedelta(hours=10):
        raise RuntimeError(f"Stale or future mirror list: {name} {stamp}")
    hits = {}
    total = 0
    for line in lines:
        if not line or line.startswith(("!", "[")):
            continue
        if not line.startswith("||") or not line.endswith("^"):
            raise RuntimeError(f"Unexpected mirror rule format: {name}")
        total += 1
        rule = line[2:-1].lower().removeprefix("*.")
        if rule in wanted:
            hits[rule] = name
    if total != int(count[1]):
        raise RuntimeError(f"Incomplete mirror list: {name} ({total}/{count[1]})")
    return hits, stamp


def check(targets):
    wanted = set()
    for host in targets:
        labels = host.split(".")
        wanted.update(".".join(labels[i:]) for i in range(len(labels)))
    hits, stamps = {}, []
    for name in LISTS:
        req = Request(BASE + name + ".txt", headers={"User-Agent": "hagezi-review-workflow/1.0"})
        with urlopen(req, timeout=45) as response:
            content = response.read(64000001)
        if len(content) > 64000000:
            raise RuntimeError(f"Oversized mirror list: {name}")
        found, stamp = parse(name, content, wanted, datetime.now(timezone.utc))
        print(f"MIRROR list={name} build={stamp.isoformat()} matches={len(found)}")
        stamps.append(stamp)
        hits.update(found)
    blocked = {}
    for host in targets:
        labels = host.split(".")
        for i in range(len(labels)):
            parent = ".".join(labels[i:])
            if parent in hits:
                blocked[host] = f"{hits[parent]}.txt ({parent})"
                break
    return blocked, min(stamps)


def filter_queue(queue):
    targets = set(queue)
    for record in queue.values():
        targets.update(record["dns"]["cname"])
    blocked, oldest = check(targets)
    for host, record in list(queue.items()):
        for name in [host, *record["dns"]["cname"]]:
            if name in blocked:
                print(f"SKIP host={host} reason=MIRROR_MATCH target={name} rule={blocked[name]}")
                del queue[host]
                break
    return oldest
