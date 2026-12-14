"""Static URL extraction and risk inspection without fetching external links."""

import ipaddress
import re
from urllib.parse import urlsplit

_URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'{}|\\^`\[\]]+",
    re.IGNORECASE,
)

_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "ow.ly",
    "shorturl.at",
}

_SUSPICIOUS_TLDS = {".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq"}

_IMPERSONATION_KEYWORDS = (
    "verify",
    "secure",
    "kyc",
    "login",
    "bank",
    "paypal",
    "amazon",
    "amzn",
    "apple",
    "netflix",
    "support",
    "refund",
    "claim",
    "prize",
    "parcel",
    "redeliver",
    "unblock",
    "billing",
)


def _is_ip_address(hostname: str) -> bool:
    """Return True if the hostname is a raw IPv4 or IPv6 address."""
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _has_impersonation_hint(hostname: str) -> bool:
    """Detect lookalike or suspicious domain patterns without claiming proof."""
    lowered = hostname.lower()
    if "xn--" in lowered:
        return True
    if any(lowered.endswith(tld) for tld in _SUSPICIOUS_TLDS):
        return True
    if "-" in lowered and any(keyword in lowered for keyword in _IMPERSONATION_KEYWORDS):
        return True
    return False


def analyze_urls(message_text: str) -> dict:
    """Extract URLs safely and evaluate static risk properties."""
    raw_matches = _URL_PATTERN.findall(message_text)
    seen: set[str] = set()
    url_reports: list[dict] = []
    max_url_risk = 0

    for raw in raw_matches:
        cleaned = raw.rstrip(".,;:!?)")
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)

        parse_target = cleaned if cleaned.lower().startswith("http") else f"http://{cleaned}"
        parsed = urlsplit(parse_target)
        hostname = (parsed.hostname or "").lower()

        uses_https = parsed.scheme.lower() == "https"
        ip_host = _is_ip_address(hostname) if hostname else False
        is_shortener = hostname in _SHORTENER_DOMAINS
        impersonation = _has_impersonation_hint(hostname) if hostname else False

        risk_points = 15  # Any external link in an unsolicited message adds baseline caution.
        if not uses_https:
            risk_points += 25
        if ip_host:
            risk_points += 35
        if is_shortener:
            risk_points += 25
        if impersonation:
            risk_points += 30

        max_url_risk = max(max_url_risk, min(100, risk_points))

        url_reports.append(
            {
                "url": cleaned,
                "hostname": hostname,
                "https": uses_https,
                "ip_hostname": ip_host,
                "shortener": is_shortener,
                "impersonation_indicators": (
                    "Needs investigation" if impersonation else "None detected"
                ),
                "external": True,
            }
        )

    return {
        "urls": url_reports,
        "url_risk_score": max_url_risk,
    }
