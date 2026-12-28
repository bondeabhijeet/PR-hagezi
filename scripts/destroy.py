"""Read-only PhishDestroy evidence. Never fetch URLs returned by the API."""
import json
from urllib.request import Request, urlopen

BASE = "https://api.destroy.tools/v1"
FEED = BASE + "/feed/primary_content.txt"


def fetch(endpoint, host):
    request = Request(f"{BASE}/{endpoint}?domain={host}",
                      headers={"User-Agent": "hagezi-review-workflow/0.2", "Accept": "application/json"})
    with urlopen(request, timeout=12) as response:
        raw = response.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("Oversized PhishDestroy response")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("domain") != host:
        raise ValueError("PhishDestroy response domain mismatch")
    return data


def select(data, fields):
    """Bound and allowlist fields before saving or sending them to Gemini."""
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


def confirmed(data, host):
    return (isinstance(data, dict) and data.get("threat") is True
            and data.get("matched_domain") == host and data.get("active") is True
            and data.get("serving") is True
            and isinstance(data.get("lists"), dict)
            and data["lists"].get("primary_content") is True)


def collect(host):
    check = fetch("check", host)
    if not confirmed(check, host):
        return None
    investigation = fetch("investigate", host)
    if not confirmed(investigation.get("verdict"), host):
        return None
    result = {
        "listing": select(check, "matched_domain severity risk_score active serving liveness liveness_checked_at listed_since checked_at source_label flags matched_keywords"),
        "lists": select(check["lists"], "primary community primary_active community_active primary_content community_content"),
    }
    # The investigation can borrow intelligence from a parent or www variant.
    if investigation.get("intel_domain") in (None, host):
        result["profile"] = select(investigation.get("profile"), "brand brand_evidence category kit drainer vt_detections vt_vendors gsb_flagged blocklist_hits detected last_alive site_status")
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
        for section, fields in {
            "classification": "target_brand scam_type kit_name drainer_type",
            "reputation": "vt_detections vt_vendors gsb_flagged blocklist_hits blocklist_count",
            "hosting": "registrar registrar_country nameservers ip_address",
            "lifecycle": "detected_at creation_date expiration_date site_status http_status last_alive killed_at",
            "evidence": "case_id urlscan_uuid",
        }.items():
            result[section] = select(intel.get(section), fields)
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
