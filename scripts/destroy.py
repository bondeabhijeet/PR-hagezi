"""Read-only PhishDestroy evidence. Never fetch URLs returned by the API."""
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.request import Request, urlopen

BASE = "https://api.destroy.tools/v1"
FEED = BASE + "/feed/primary_content.txt"

WARNING = re.compile(
    r"suspected phishing|phishing (?:warning|detected|site ahead)|deceptive site|"
    r"security warning|blocked|suspended|taken down|disabled|not found|"
    r"access denied|just a moment|attention required|verify you are human|"
    r"domain (?:parked|for sale)|site unavailable|error (?:403|404|5\d\d)", re.I)


def exclusion(evidence, now=None):
    """Require recent positive page observations, not just a recent API response."""
    now = now or datetime.now(timezone.utc)
    listing = evidence["listing"]
    life = evidence.get("lifecycle", {})
    profile = evidence.get("profile", {})
    if evidence.get("infrastructure", {}).get("shared_platform") or profile.get("ip_platform"):
        return "SHARED_PLATFORM"
    if (listing.get("liveness") != "serving" or life.get("site_status") != "alive"
            or life.get("http_status") != 200 or life.get("killed_at")
            or profile.get("site_status", "alive") != "alive" or profile.get("killed_at")):
        return "PAGE_NOT_CONFIRMED"
    for stamp, hours in ((listing.get("liveness_checked_at"), 6), (life.get("last_alive"), 24)):
        try:
            age = now - datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError, OverflowError):
            return "MISSING_PAGE_TIMESTAMP"
        if not timedelta(0) <= age <= timedelta(hours=hours):
            return "STALE_PAGE"
    title = evidence.get("page_title")
    if not title or WARNING.search(title):
        return "WARNING_OR_UNKNOWN_PAGE"
    return None


class DomainMismatch(ValueError):
    """The API returned evidence for a different hostname."""


def fetch(endpoint, host):
    request = Request(f"{BASE}/{endpoint}?domain={host}",
                      headers={"User-Agent": "hagezi-review-workflow/0.2", "Accept": "application/json"})
    with urlopen(request, timeout=12) as response:
        raw = response.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("Oversized PhishDestroy response")
    data = json.loads(raw)
    if not isinstance(data, dict) or not isinstance(data.get("domain"), str):
        raise ValueError("Missing PhishDestroy response domain")
    if data["domain"] != host:
        raise DomainMismatch("PhishDestroy response domain mismatch")
    return data


def select(data, fields):
    """Bound and allowlist fields before saving them in the review queue."""
    result = {}
    if isinstance(data, dict):
        for field in fields.split():
            value = data.get(field)
            if isinstance(value, str):
                value = " ".join(value.split())[:120]
            if isinstance(value, list):
                value = [s[:50] for s in value[:15] if isinstance(s, str)]
            if isinstance(value, (str, int, float, list)) and value != "" and value != []:
                result[field] = value
    return result


def confirmed(data, host, tier="primary"):
    return (isinstance(data, dict) and data.get("threat") is True
            and data.get("matched_domain") == host and data.get("active") is True
            and data.get("serving") is True
            and isinstance(data.get("lists"), dict)
            and data["lists"].get(tier + "_content") is True)


def collect(host, tier="primary"):
    check = fetch("check", host)
    if not confirmed(check, host, tier):
        return None
    investigation = fetch("investigate", host)
    if not confirmed(investigation.get("verdict"), host, tier):
        return None
    result = {
        "listing": select(check, "matched_domain severity risk_score active serving liveness liveness_checked_at listed_since checked_at source_label flags matched_keywords"),
        "lists": select(check["lists"], "primary community primary_active community_active primary_content community_content"),
    }
    # The investigation can borrow intelligence from a parent or www variant.
    if investigation.get("intel_domain") in (None, host):
        result["profile"] = select(investigation.get("profile"), "brand brand_evidence category kit drainer vt_detections vt_vendors gsb_flagged blocklist_hits detected last_alive site_status killed_at ip_platform")
        result["infrastructure"] = select(investigation.get("infrastructure"), "shared_platform cloudflare known_phishing_on_ip")
        result["registration"] = select(investigation.get("registration"), "created registrar age_days")
    prediction = investigation.get("assessment")
    if isinstance(prediction, dict):
        result["prediction"] = select(prediction, "risk score max_score")
        signals = prediction.get("signals")
        if isinstance(signals, list):
            result["prediction"]["signals"] = [select(s, "signal") for s in signals[:8]]

    detail = fetch("intel", host)
    intel = detail.get("intel")
    if detail.get("found") is True and isinstance(intel, dict) and intel.get("domain") == host:
        fingerprint = intel.get("fingerprint")
        if isinstance(fingerprint, dict) and isinstance(fingerprint.get("page_title"), str):
            result["page_title"] = " ".join(fingerprint["page_title"].split())[:512]
        for section, fields in {
            "classification": "target_brand scam_type kit_name drainer_type",
            "reputation": "vt_detections vt_vendors gsb_flagged blocklist_hits blocklist_count",
            "hosting": "registrar registrar_country nameservers ip_address",
            "lifecycle": "detected_at creation_date expiration_date site_status http_status last_alive killed_at",
            "evidence": "case_id urlscan_uuid",
        }.items():
            result[section] = select(intel.get(section), fields)
    if tier == "community":
        # A community submission alone is insufficient evidence.
        vendors = result.get("reputation", {}).get("vt_vendors", [])
        if len({name.strip().casefold() for name in vendors if name.strip()}) < 2:
            return None
    return {k: v for k, v in result.items() if v}


def render(host, evidence):
    links = " · ".join(f"[{name}]({BASE}/{name}?domain={host})"
                       for name in ("check", "investigate", "intel"))
    lines = [f"**PhishDestroy evidence** · {links}", ""]
    for section, keys in (
        ("listing", "severity risk_score listed_since liveness liveness_checked_at checked_at"),
        ("profile", "brand brand_evidence category kit drainer vt_detections gsb_flagged"),
        ("classification", "target_brand scam_type kit_name drainer_type"),
        ("lifecycle", "detected_at http_status last_alive site_status"),
        ("reputation", "vt_detections gsb_flagged blocklist_count"),
        ("registration", "created registrar"),
        ("infrastructure", "shared_platform known_phishing_on_ip"),
        ("prediction", "risk score max_score"),
        ("evidence", "case_id urlscan_uuid"),
    ):
        values = select(evidence.get(section), keys)
        if values:
            summary = ", ".join(f"{k}={v}" for k, v in values.items())
            lines.append(f"- {section.capitalize()} `{summary.replace(chr(96), chr(39)).replace('@', '(at)')}`")
    return lines + [""]
