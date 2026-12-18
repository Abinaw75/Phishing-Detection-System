import re
from urllib.parse import urlparse
import tldextract

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "paypal", "confirm", "password", "suspended", "wallet"
]

IP_REGEX = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}$"
)

def normalize_url(url: str) -> str:
    url = url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
    return url

def extract_features(raw_url: str) -> dict:
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    ext = tldextract.extract(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    has_ip = 1 if IP_REGEX.match(hostname) else 0
    is_https = 1 if parsed.scheme == "https" else 0
    url_length = len(url)
    hostname_length = len(hostname)
    num_dots = url.count(".")
    num_hyphens = hostname.count("-")
    num_at = url.count("@")
    num_subdomains = len(ext.subdomain.split(".")) if ext.subdomain else 0
    num_digits = sum(c.isdigit() for c in url)
    num_special = len(re.findall(r"[^\w\s./:-]", url))
    has_suspicious_kw = 1 if any(kw in url.lower() for kw in SUSPICIOUS_KEYWORDS) else 0
    has_double_slash_path = 1 if "//" in path else 0
    has_port = 1 if parsed.port is not None else 0

    vector = [
        url_length,
        hostname_length,
        num_dots,
        num_hyphens,
        num_at,
        num_subdomains,
        num_digits,
        num_special,
        has_ip,
        is_https,
        has_suspicious_kw,
        has_double_slash_path,
        has_port,
        len(query),
    ]

    reasons = []
    if has_ip:
        reasons.append("Uses a raw IP address instead of a domain name")
    if not is_https:
        reasons.append("Does not use HTTPS encryption")
    if num_at > 0:
        reasons.append("Contains '@' symbol (often used to mask the real domain)")
    if num_subdomains >= 3:
        reasons.append("Unusually high number of subdomains")
    if url_length > 75:
        reasons.append("Unusually long URL")
    if num_hyphens >= 2:
        reasons.append("Multiple hyphens in the hostname")
    if has_suspicious_kw:
        reasons.append("Contains phishing-related keywords (e.g., login, verify, secure)")
    if has_double_slash_path:
        reasons.append("Contains suspicious redirect ('//') in the path")

    return {
        "normalized_url": url,
        "vector": vector,
        "details": {
            "url_length": url_length,
            "is_https": bool(is_https),
            "has_ip": bool(has_ip),
            "subdomains": num_subdomains,
            "suspicious_keywords": bool(has_suspicious_kw),
        },
        "reasons": reasons,
    }