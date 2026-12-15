"""Static URL feature extraction.

IMPORTANT: nothing in this module performs any network request. URLs are only
parsed as strings; they are never visited, resolved, downloaded or executed.

Design note on ``https``: the public training data has a strong protocol
artefact (legitimate list: ~5% HTTPS because it was scraped in 2015; PhishTank
list: ~46% HTTPS). A model that trained on that column would learn "HTTPS =>
phishing", which is false today. ``https`` is therefore *extracted and shown to
the user as an indicator* but is excluded from ``MODEL_FEATURES``.
"""
from __future__ import annotations

import math
import re
from pathlib import Path
from urllib.parse import urlparse

import tldextract

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # offline snapshot

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "t.ly", "s.id", "lnkd.in", "bl.ink",
    "v.gd", "shorte.st", "adf.ly", "bc.vc", "soo.gd", "clck.ru", "qr.ae", "tr.im",
}
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "update", "secure", "security",
    "account", "banking", "confirm", "password", "passwd", "webscr", "suspend", "suspended",
    "unlock", "wallet", "billing", "invoice", "alert", "recover", "validate", "authenticate",
    "credential", "payment", "support", "helpdesk", "limited", "restore", "reactivate",
]
BRANDS = [
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "google", "gmail",
    "amazon", "netflix", "facebook", "instagram", "whatsapp", "linkedin", "dropbox",
    "docusign", "adobe", "dhl", "fedex", "usps", "chase", "wellsfargo", "bankofamerica",
    "citibank", "hsbc", "gcash", "paymaya", "bdo", "bpi", "metrobank", "unionbank",
    "landbank", "ebay", "steam", "binance", "coinbase", "metamask",
]
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "link", "work",
    "support", "loan", "country", "kim", "men", "review", "party", "icu", "buzz", "rest",
    "cam", "monster", "cyou", "sbs", "cfd", "live", "online", "site", "shop", "club",
}
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HEX_IP_RE = re.compile(r"^0x[0-9a-f]+$", re.I)
DEC_IP_RE = re.compile(r"^\d{8,10}$")

MODEL_FEATURES = [
    "url_length", "domain_length", "path_length", "query_length", "n_dots", "n_subdomains",
    "n_hyphens", "n_underscores", "n_digits", "digit_ratio", "n_special_chars", "has_at",
    "has_ip", "has_port", "is_shortener", "n_suspicious_keywords", "risky_tld",
    "path_depth", "has_double_slash_path", "has_punycode", "domain_entropy", "n_encoded_chars",
    "brand_in_subdomain_or_path", "n_params", "longest_token", "domain_digit_count",
    "domain_hyphens", "tld_length", "domain_rank_bucket",
]
ALL_FEATURES = MODEL_FEATURES + ["https"]


_RANK_FILE = Path(__file__).resolve().parent.parent / "models" / "top_domains_100k.txt"
_RANK: dict | None = None


def reset_rank_cache():
    global _RANK
    _RANK = None


def domain_rank_bucket(reg_domain: str) -> int:
    """Reputation signal from a public top-domains list (offline lookup, no network).
    3 = rank <= 10,000; 2 = rank <= 100,000; 0 = not in the list. Compromised/abused popular
    domains (e.g. file-hosting platforms) are in the list too, so this is only one signal."""
    global _RANK
    if _RANK is None:
        _RANK = {}
        if _RANK_FILE.exists():
            for i, d in enumerate(_RANK_FILE.read_text().split(), 1):
                _RANK[d.strip().lower()] = i
    r = _RANK.get(reg_domain.lower())
    return 0 if r is None else (3 if r <= 10000 else 2)


class InvalidURL(ValueError):
    """Raised when a string cannot be interpreted as a URL."""


def validate_url(raw: str) -> tuple[bool, str]:
    """Light syntactic validation. Returns (is_valid, reason)."""
    if raw is None or not str(raw).strip():
        return False, "Empty input."
    s = str(raw).strip()
    if len(s) > 4096:
        return False, "URL is longer than 4096 characters."
    if re.search(r"\s", s):
        return False, "URL contains whitespace."
    try:
        host = _parse(s)[0]
    except Exception:
        return False, "URL could not be parsed."
    if not host:
        return False, "No host/domain found."
    if not (IPV4_RE.match(host) or HEX_IP_RE.match(host) or DEC_IP_RE.match(host)):
        if "." not in host:
            return False, "Host has no top-level domain."
    return True, "ok"


def _parse(raw: str):
    """Return (host, port, path, query, scheme). Scheme is guessed if absent."""
    s = raw.strip()
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s))
    p = urlparse(s if has_scheme else "http://" + s)
    host = (p.hostname or "").lower()
    scheme = p.scheme.lower() if has_scheme else ""
    try:
        port = p.port
    except ValueError:
        port = None
    return host, port, p.path or "", p.query or "", scheme


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def split_domain(host: str):
    ext = _EXTRACT(host)
    return ext.subdomain, ext.domain, ext.suffix


def registered_domain(url: str) -> str:
    host = _parse(url)[0]
    ext = _EXTRACT(host)
    return ".".join(p for p in (ext.domain, ext.suffix) if p) or host


def url_features(raw: str) -> dict:
    """Extract the static feature dictionary for one URL (no network access)."""
    ok, reason = validate_url(raw)
    if not ok:
        raise InvalidURL(reason)
    host, port, path, query, scheme = _parse(raw)
    sub, dom, suf = split_domain(host)
    is_ip = bool(IPV4_RE.match(host) or HEX_IP_RE.match(host) or DEC_IP_RE.match(host))
    # Length features are computed on the scheme-less URL (see module docstring).
    stripped = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", raw.strip())
    lower = stripped.lower()
    reg_domain = ".".join(p for p in (dom, suf) if p) or host
    non_reg_text = (sub + "/" + path + "?" + query).lower()
    tokens = [t for t in re.split(r"[^a-z0-9]+", lower) if t]
    brand_hit = any(b in non_reg_text and b != dom for b in BRANDS)
    specials = sum(lower.count(c) for c in "@?&=_%~#$!*")
    sub_count = len([p for p in sub.split(".") if p]) if sub else 0
    return {
        "url_length": len(stripped),
        "domain_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "n_dots": host.count("."),
        "n_subdomains": sub_count,
        "n_hyphens": lower.count("-"),
        "n_underscores": lower.count("_"),
        "n_digits": sum(c.isdigit() for c in lower),
        "digit_ratio": sum(c.isdigit() for c in lower) / max(len(lower), 1),
        "n_special_chars": specials,
        "has_at": int("@" in stripped.split("/")[0] or "@" in stripped),
        "has_ip": int(is_ip),
        "has_port": int(port is not None and port not in (80, 443)),
        "is_shortener": int(reg_domain in SHORTENERS or host in SHORTENERS),
        "n_suspicious_keywords": sum(k in lower for k in SUSPICIOUS_KEYWORDS),
        "risky_tld": int(suf.split(".")[-1] in RISKY_TLDS) if suf else 0,
        "path_depth": len([p for p in path.split("/") if p]),
        "has_double_slash_path": int("//" in path),
        "has_punycode": int("xn--" in host),
        "domain_entropy": _entropy(host),
        "n_encoded_chars": len(re.findall(r"%[0-9a-fA-F]{2}", stripped)),
        "brand_in_subdomain_or_path": int(brand_hit),
        "n_params": len([q for q in query.split("&") if q]),
        "longest_token": max((len(t) for t in tokens), default=0),
        "domain_digit_count": sum(c.isdigit() for c in host),
        "domain_hyphens": host.count("-"),
        "tld_length": len(suf),
        "domain_rank_bucket": domain_rank_bucket(reg_domain),
        "https": int(scheme == "https"),
    }


def url_feature_vector(raw: str) -> list[float]:
    f = url_features(raw)
    return [f[k] for k in MODEL_FEATURES]


def describe_url_indicators(raw: str) -> list[dict]:
    """Human-readable indicators (severity: high / medium / low / info)."""
    f = url_features(raw)
    host, _, path, query, scheme = _parse(raw)
    sub, dom, suf = split_domain(host)
    ind: list[dict] = []

    def add(sev, title, detail):
        cat = re.sub(r"[^a-z]+", "_", re.sub(r"\d+|\(s\)", "", title.lower())).strip("_")
        ind.append({"category": "url_" + cat, "severity": sev, "indicator": title, "detail": detail, "evidence": ""})

    if f["has_ip"]:
        add("high", "IP address used as host", "Legitimate services almost always use a registered domain name, not a raw IP.")
    if f["has_at"]:
        add("high", "'@' symbol in URL", "Everything before '@' is ignored by browsers, so it can hide the real destination.")
    if f["is_shortener"]:
        add("medium", "URL shortening service", "The real destination is hidden. Expand it with a safe previewer before trusting it.")
    if f["has_punycode"]:
        add("high", "Punycode (xn--) domain", "May be an internationalised look-alike (homograph) of a trusted brand.")
    if f["brand_in_subdomain_or_path"]:
        add("high", "Brand name outside the registered domain", f"A well-known brand appears in the sub-domain/path, but the real domain is '{dom}.{suf}'.")
    if f["n_suspicious_keywords"]:
        hits = [k for k in SUSPICIOUS_KEYWORDS if k in (host + path + query).lower()]
        add("medium", f"{f['n_suspicious_keywords']} sensitive keyword(s)", "Found: " + ", ".join(hits[:8]) + ". Credential-harvesting pages commonly use such words.")
    if f["risky_tld"]:
        add("medium", f"Higher-risk TLD '.{suf}'", "Some TLDs are disproportionately used for abusive registrations.")
    if f["n_subdomains"] >= 3:
        add("medium", f"{f['n_subdomains']} sub-domain levels", "Deeply nested sub-domains are used to bury the real domain.")
    if f["url_length"] > 100:
        add("low", f"Long URL ({f['url_length']} characters)", "Long URLs can hide the real destination or carry tracking/obfuscated data.")
    if f["n_hyphens"] >= 3 or f["domain_hyphens"] >= 2:
        add("low", "Many hyphens", "Hyphen-heavy domains often imitate brands (e.g. secure-login-bank).")
    if f["has_port"]:
        add("medium", "Non-standard port", "Unusual for ordinary public websites.")
    if f["n_encoded_chars"] >= 3:
        add("low", "Heavy percent-encoding", "May be used to obfuscate the destination.")
    if f["domain_digit_count"] >= 4:
        add("low", "Many digits in domain", "Algorithmically generated or throw-away domains often contain digit runs.")
    if f["has_double_slash_path"]:
        add("low", "'//' inside path", "Can indicate a redirect-style construct.")
    rb = f["domain_rank_bucket"]
    if rb:
        add("info", "Domain is in a public popularity list", f"'{dom}.{suf}' is among the most-visited domains (top {'10,000' if rb == 3 else '100,000'}). "
            "Popular platforms can still host attacker-controlled pages, so this lowers but does not remove risk.")
    else:
        add("info", "Domain not in the top-100,000 popularity list", "Unknown or low-traffic domains carry less reputation; this is not proof of malice.")
    if scheme == "https":
        add("info", "Uses HTTPS", "HTTPS only means the connection is encrypted – attackers also use HTTPS, so it does NOT show the site is safe.")
    elif scheme == "http":
        add("low", "No HTTPS (plain HTTP)", "Traffic is not encrypted; never enter credentials on such a page.")
    else:
        add("info", "No scheme given", "Analysed as entered; HTTPS status unknown.")
    return ind
