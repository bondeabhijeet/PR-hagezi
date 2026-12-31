"""Require a complete live Listseek result for each candidate and its DNS family."""
from datetime import datetime, timezone
import json
import re
from urllib.parse import urlencode
from urllib.request import Request, urlopen

BASE = "https://hagezi-mirror.dnsbunker.org/"
PSL = "https://publicsuffix.org/list/public_suffix_list.dat"


def read(url):
    request = Request(url, headers={"User-Agent": "hagezi-review-workflow/1.0"})
    with urlopen(request, timeout=60) as response:
        data = response.read(8000001)
    if len(data) > 8000000:
        raise RuntimeError("Oversized coverage response")
    return data.decode("utf-8")


def suffix_rules():
    text = read(PSL)
    if "// ===END PRIVATE DOMAINS===" not in text:
        raise RuntimeError("Incomplete public suffix list")
    return {line.strip().encode("idna").decode().lower() for line in text.splitlines()
            if line.strip() and not line.startswith("//")}


def family(host, rules):
    """Return exact host, parents through registrable root, and root wildcard."""
    labels = host.split(".")
    names = [".".join(labels[i:]) for i in range(len(labels))]
    for i, name in enumerate(names):
        if "!" + name in rules:
            root = i
            break
        if name in rules or (i + 1 < len(names) and "*." + names[i + 1] in rules):
            root = i - 1
            break
    else:
        return set()
    if root < 0:
        return set()
    return set(names[:root+1]) | {"*." + names[root]}


def catalog():
    names = set(re.findall(r'href="([a-z0-9.-]+)\.txt"', read(BASE + "adblock/")))
    if len(names) < 58 or not {"tif", "nrd7", "dga30", "ultimate"} <= names:
        raise RuntimeError("Incomplete official list catalog")
    return names


def batches(names):
    group = []
    for name in sorted(names):
        if group and (len(group) == 50 or len(urlencode({"domains": "\n".join(group+[name])})) > 3500):
            yield group
            group = []
        group.append(name)
    if group:
        yield group


def validate(data, group, expected):
    if (not isinstance(data, dict) or data.get("queried") != len(expected)
            or set(data.get("lists", {})) != expected
            or any(data.get(key) != [] for key in ("missing", "failed"))
            or any(data.get(key) != 0 for key in ("invalid", "stale", "skippedBoth"))
            or data.get("partial") is not False or data.get("truncated") is not False):
        raise RuntimeError("Incomplete, stale or truncated Listseek response")
    results = data.get("results")
    if not isinstance(results, list) or len(results) != len(group) or {r.get("display") for r in results} != set(group):
        raise RuntimeError("Listseek did not return every requested name")
    rejected = {}
    for result in results:
        name = result["display"]
        if result.get("core") != name.removeprefix("*.") or result.get("incomplete") is not False:
            rejected[name] = "incomplete"
        elif result.get("rows") != [] or result.get("removed") != []:
            rejected[name] = "listed or previously removed"
        elif result.get("dead") is not False or result.get("dns") != "ok":
            rejected[name] = "DNS uncertain"
    return rejected


def filter_queue(queue):
    rules, expected = suffix_rules(), catalog()
    checks = {}
    for host, record in queue.items():
        groups = [family(name, rules) for name in [host, *record["dns"]["cname"]]]
        checks[host] = set.union(*groups) if all(groups) else set()
    rejected = {}
    for group in batches(set().union(*checks.values())):
        query = urlencode({"api": 1, "nrd_dga": 1, "domains": "\n".join(group)})
        data = json.loads(read(BASE + "listseek.php?" + query))
        rejected.update(validate(data, group, expected))
        print(f"LISTSEEK lists={len(expected)} queries={len(group)}")
    checked = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for host, names in checks.items():
        hits = names.intersection(rejected)
        if not names or hits:
            reason = "unknown registrable root"
            if hits:
                target = sorted(hits)[0]
                reason = f"{target} {rejected[target]}"
            print(f"SKIP host={host} reason=LISTSEEK {reason}")
            del queue[host]
        else:
            queue[host]["listseek"] = {"checked": checked, "lists": len(expected), "queries": sorted(names)}
    return len(expected), checked
