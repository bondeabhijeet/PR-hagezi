"""Look up existing public observations. Never submit a URL or load a suspect page."""
from datetime import datetime, timedelta, timezone
import json
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen
from uuid import UUID


def lookup(hosts):
    latest = {}
    for start in range(0, len(hosts), 35):
        group = hosts[start:start+35]
        query = "page.domain.keyword:(" + " OR ".join(group) + ") AND date:>now-6h"
        url = "https://urlscan.io/api/v1/search/?" + urlencode({"q": query, "size": 100})
        try:
            with urlopen(Request(url, headers={"User-Agent": "hagezi-review-workflow/1.0"}), timeout=20) as response:
                data = json.loads(response.read(4_000_000))
            rows = data["results"]
            if not isinstance(rows, list):
                raise ValueError("Missing scan results")
        except (OSError, KeyError, ValueError, TypeError) as exc:
            print(f"URLSCAN_WARNING {type(exc).__name__} status={getattr(exc, 'code', 'unknown')}")
            break
        for row in rows:
            try:
                page, task = row["page"], row["task"]
                host = page["domain"].lower()
                stamp = datetime.fromisoformat(task["time"].replace("Z", "+00:00"))
                if host in group and stamp.tzinfo and (host not in latest or stamp > latest[host][0]):
                    latest[host] = (stamp, row)
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
    print(f"URLSCAN_CHECKED={len(hosts)} RECENT_RECORDS={len(latest)}")
    return latest


def validate(host, observation, warning, paths=None, now=None):
    if not observation:
        return None
    stamp, row = observation
    age = (now or datetime.now(timezone.utc)) - stamp
    if not timedelta(0) <= age <= timedelta(hours=6):
        return None
    try:
        page, task = row["page"], row["task"]
        title = " ".join(page["title"].split())
        if not title or warning.search(title) or str(page["status"]) != "200":
            return None
        if page["domain"].lower() != host or task["domain"].lower() != host:
            return None
        for entry in (task, page):
            parsed = urlsplit(entry["url"])
            if parsed.scheme not in ("http", "https") or parsed.hostname != host:
                return None
            if paths is not None and (parsed.path or "/") not in paths:
                return None
        return {"id": str(UUID(task["uuid"])), "observed": stamp.isoformat()}
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
