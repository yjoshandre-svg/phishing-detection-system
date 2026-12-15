"""Rule-based threat analysis: indicators, explanations, consequences, recommendations.

The machine-learning model produces the probability. This module (a) *explains*
the verdict with human-readable indicators and (b) may *escalate* (never
downgrade) the ML verdict when strong, well-known phishing patterns are present.
Both the ML-only verdict and the final verdict are always reported.
"""
from __future__ import annotations

import html as _html
import re

from src.feature_extraction import BRANDS, SHORTENERS, url_features, registered_domain, InvalidURL
from src.preprocessing import extract_urls

LEVELS = {"SAFE": 0, "SUSPICIOUS": 1, "PHISHING": 2}
NAMES = {v: k for k, v in LEVELS.items()}

_I = re.I
RULES = {
    "urgency": (
        "medium", "Urgent or pressuring language",
        re.compile(r"\b(urgent(ly)?|immediately|right away|asap|within \d+ ?(hours?|hrs?|days?)|expires? (today|soon|in)|"
                   r"last (chance|warning|notice)|final (notice|warning|reminder)|act now|limited time|time[- ]sensitive|"
                   r"before it'?s too late|failure to .{0,40}(will|may) (result|lead)|"
                   r"(account|access|card) (will|has|have) (be(en)? )?(suspended|closed|locked|disabled|terminated|limited|blocked))\b", _I),
        "Attackers create time pressure so victims act before thinking."),
    "threat": (
        "medium", "Threatening / alarming language",
        re.compile(r"\b(suspended|terminat(ed|ion)|deactivat(ed|ion)|legal action|arrest(ed)?|penalt(y|ies)|"
                   r"unauthori[sz]ed (access|activity|login|transaction|sign[- ]?in)|suspicious (activity|login|sign[- ]?in)|"
                   r"compromised|security (alert|breach)|closed permanently|unusual (activity|sign[- ]?in))\b", _I),
        "Fear of losing access or money is a classic phishing lever."),
    "credential_request": (
        "high", "Request for password / login credentials",
        re.compile(r"\b(verify|confirm|update|validate|re-?enter|provide|enter|submit|reset|send)\b[^.\n]{0,50}\b(password|passcode|pin|username|log-?in (details|credentials|information)|credentials|account (details|information))\b"
                   r"|\b(password|passcode)\b[^.\n]{0,30}\b(expired?|expires|required|needed|must be)\b"
                   r"|\b(sign|log)[- ]?in\b[^.\n]{0,25}\b(to|and) (verify|confirm|restore|unlock|keep|secure|reactivate)\b"
                   r"|\bclick (here|the link|below|this link)\b[^.\n]{0,30}\b(verify|confirm|log ?in|sign ?in|unlock|restore|reactivate|update|secure)\b", _I),
        "Legitimate organisations do not ask you to disclose or 'confirm' a password by email/SMS."),
    "sensitive_info": (
        "high", "Request for sensitive personal / financial data",
        re.compile(r"\b(send|provide|reply with|share|enter|confirm|verify|submit|give|tell|update)\b[^.\n]{0,60}\b(social security|ssn|credit card|card number|cvv|cvc|expiry date|bank account|account number|routing number|one[- ]time (password|code|pin)|otp|verification code|security code|date of birth|tax id|passport)\b", _I),
        "Identity or payment data can be used for fraud and account takeover."),
    "lure": (
        "medium", "Prize / reward / refund lure",
        re.compile(r"\b(you('ve| have)? (won|been selected)|winner|lottery|prize|claim your|free (gift|iphone|ticket|voucher)|congratulations|inheritance|unclaimed|refund (is )?(pending|waiting|available)|cash ?back)\b", _I),
        "Too-good-to-be-true offers are used to lure victims into disclosing data or paying fees."),
    "attachment": (
        "medium", "Risky attachment / macro request",
        re.compile(r"\b(open|view|see|download|run) (the )?(attached|attachment)|enable (macros|content|editing)|\b\w+\.(exe|scr|js|iso|docm|xlsm|vbs|jar|bat)\b", _I),
        "Malicious attachments are a common malware delivery route."),
    "generic_greeting": (
        "low", "Generic greeting",
        re.compile(r"\b(dear (customer|user|member|client|account ?holder|valued|sir|madam|friend)|valued customer)\b", _I),
        "Real providers usually address you by name."),
    "support_impersonation": (
        "medium", "Impersonation of a support / security team",
        re.compile(r"\b(security|support|billing|account|help ?desk|it|admin(istrator)?|customer service|verification|fraud) (team|department|center|centre|desk)\b", _I),
        "Attackers pose as an authority to gain trust."),
}
GUARD = re.compile(r"\b(never (ask|share|send|provide|request|disclose)|do not (share|disclose|provide|reply)|don'?t (share|disclose|provide)|will never (ask|request|call))\b", _I)
BRAND_RE = re.compile(r"\b(" + "|".join(sorted(BRANDS, key=len, reverse=True)) + r")\b", _I)
HTML_LINK_RE = re.compile(r"<a\s[^>]*href=[\"']?([^\"' >]+)[\"']?[^>]*>(.*?)</a>", _I | re.S)
_MAX_EVIDENCE = 90


def _snippet(text: str, m: re.Match) -> str:
    s = max(0, m.start() - 20); e = min(len(text), m.end() + 20)
    out = re.sub(r"\s+", " ", text[s:e]).strip()
    return ("…" if s else "") + out[:_MAX_EVIDENCE + 40] + ("…" if e < len(text) else "")


def find_text_indicators(text: str) -> list[dict]:
    """Return indicator dicts: category, severity, indicator, detail, evidence."""
    out: list[dict] = []
    guard = bool(GUARD.search(text))
    for cat, (sev, title, rx, why) in RULES.items():
        m = rx.search(text)
        if not m:
            continue
        if guard and cat in ("credential_request", "sensitive_info"):
            out.append({"category": cat + "_guarded", "severity": "info", "indicator": title + " (warning context)",
                        "detail": "A credential/data keyword appears together with a 'never share…' style warning, so it was not counted as a request.",
                        "evidence": _snippet(text, m)})
            continue
        out.append({"category": cat, "severity": sev, "indicator": title, "detail": why, "evidence": _snippet(text, m)})
    brands = sorted({b.lower() for b in BRAND_RE.findall(text)})
    if brands:
        out.append({"category": "brand", "severity": "low", "indicator": "Brand / organisation referenced",
                    "detail": "Mentions: " + ", ".join(brands[:6]) + ". Verify the sender's real domain; attackers imitate well-known brands.",
                    "evidence": ""})
    letters = [w for w in re.findall(r"[A-Za-z]{3,}", text)]
    caps = sum(w.isupper() for w in letters)
    if text.count("!") >= 3 or (len(letters) >= 8 and caps / max(len(letters), 1) > 0.3):
        out.append({"category": "formatting", "severity": "low", "indicator": "Excessive exclamation marks / ALL-CAPS",
                    "detail": "Shouting-style formatting is common in scams and spam.", "evidence": ""})
    # links
    for href, label in HTML_LINK_RE.findall(text):
        lab = re.sub(r"<[^>]+>", "", label).strip()
        if re.match(r"(?i)(https?://|www\.)", lab):
            try:
                if registered_domain(lab) != registered_domain(href):
                    out.append({"category": "link_mismatch", "severity": "high", "indicator": "Link text differs from real destination",
                                "detail": f"Displayed '{lab[:50]}' but points to '{href[:60]}'.", "evidence": ""})
            except Exception:
                pass
    return out


def analyze_links(text: str, url_scorer=None) -> list[dict]:
    """Static analysis of every URL inside a message. Never fetches anything."""
    links = []
    for u in extract_urls(text)[:15]:
        item = {"url": u}
        try:
            f = url_features(u)
            item["features"] = {k: f[k] for k in ("has_ip", "is_shortener", "has_at", "n_suspicious_keywords", "risky_tld", "https")}
            item["flags"] = [n for n, c in (("IP address host", f["has_ip"]), ("URL shortener", f["is_shortener"]),
                                            ("'@' in URL", f["has_at"]), ("sensitive keywords", f["n_suspicious_keywords"] >= 2),
                                            ("higher-risk TLD", f["risky_tld"]), ("brand outside domain", f["brand_in_subdomain_or_path"])) if c]
            if url_scorer:
                r = url_scorer(u)
                item["ml_label"], item["ml_probability"] = r["ml_label"], r["ml_probability"]
        except InvalidURL:
            item["flags"] = ["could not be parsed"]
        links.append(item)
    return links


def link_indicators(links: list[dict]) -> list[dict]:
    out = []
    if not links:
        return out
    out.append({"category": "has_links", "severity": "info", "indicator": f"{len(links)} link(s) found",
                "detail": "Links were analysed statically; none were opened.", "evidence": ", ".join(l["url"][:60] for l in links[:3])})
    for l in links:
        fl = l.get("flags", [])
        if "URL shortener" in fl:
            out.append({"category": "suspicious_link", "severity": "high", "indicator": "Shortened link hides its destination",
                        "detail": "Shorteners are widely used to conceal phishing pages.", "evidence": l["url"][:80]})
        if "IP address host" in fl:
            out.append({"category": "suspicious_link", "severity": "high", "indicator": "Link uses a raw IP address",
                        "detail": "Legitimate services use domain names.", "evidence": l["url"][:80]})
        if l.get("ml_label") == "PHISHING":
            out.append({"category": "suspicious_link", "severity": "high", "indicator": "URL model rates a link as PHISHING",
                        "detail": f"The trained URL model gave {l['ml_probability']*100:.0f}% malicious probability.", "evidence": l["url"][:80]})
        elif {"brand outside domain", "sensitive keywords", "'@' in URL"} & set(fl):
            out.append({"category": "suspicious_link", "severity": "medium", "indicator": "Link has phishing-like structure",
                        "detail": ", ".join(fl), "evidence": l["url"][:80]})
    return out


def escalation_floor(indicators: list[dict]) -> tuple[str, list[str]]:
    """Minimum verdict implied by rule indicators + reasons. Only ever raises the ML verdict."""
    cats = {i["category"] for i in indicators if i["severity"] != "info"}
    strong = {"credential_request", "sensitive_info", "link_mismatch"} & cats
    pressure = {"urgency", "threat", "suspicious_link", "lure", "attachment", "support_impersonation"} & cats
    weak = cats - {"generic_greeting", "formatting", "brand"}
    reasons = []
    if strong and pressure:
        reasons.append("Credential/sensitive-data request combined with pressure, a risky link or impersonation.")
        return "PHISHING", reasons
    if "suspicious_link" in cats and ({"urgency", "threat", "lure"} & cats):
        reasons.append("Risky link combined with urgent, threatening or lure language.")
        return "PHISHING", reasons
    if strong:
        reasons.append("Message asks for credentials or sensitive data.")
        return "SUSPICIOUS", reasons
    if "suspicious_link" in cats:
        reasons.append("Message contains a link with strong phishing characteristics.")
        return "SUSPICIOUS", reasons
    if len(weak) >= 2:
        reasons.append("Several independent phishing-style patterns appear together.")
        return "SUSPICIOUS", reasons
    return "SAFE", reasons


def combine(ml_label: str, floor: str) -> str:
    return NAMES[max(LEVELS[ml_label], LEVELS[floor])]


def risk_level(label: str, prob: float, n_high: int) -> str:
    if label == "SAFE":
        return "Low"
    if label == "SUSPICIOUS":
        return "High" if n_high >= 2 else "Medium"
    return "Critical" if (prob >= 0.9 or n_high >= 2) else "High"


CONSEQUENCES = {
    "text": {
        "PHISHING": ["Credential theft and account takeover (email, banking, social media).",
                     "Financial loss through fraudulent transfers or card misuse.",
                     "Identity theft using disclosed personal data.",
                     "Malware / ransomware infection if links or attachments are opened.",
                     "Lateral spread: your compromised account is used to phish your contacts or organisation."],
        "SUSPICIOUS": ["Possible credential or data disclosure if you respond or click.",
                       "Possible exposure to malicious links or attachments.",
                       "Time wasted on, or money lost to, a scam if it is genuinely fraudulent."],
        "SAFE": ["No strong threat pattern was found, but no automated tool can prove a message is safe. Stay alert."],
    },
    "url": {
        "PHISHING": ["A fake login page could capture your username, password and MFA codes.",
                     "Drive-by download or malware delivery if the page is opened.",
                     "Payment-card or personal-data theft via fake forms.",
                     "Session / cookie theft leading to account takeover."],
        "SUSPICIOUS": ["The destination could be a credential-harvesting or malware site.",
                       "If it is a shortener or redirector, the real target is hidden until opened."],
        "SAFE": ["No strong threat pattern was found, but a clean result is not a guarantee: new phishing sites are not in any training data."],
    },
}

RECS = {
    "PHISHING": ["Do NOT click any link, open attachments or reply.",
                 "Do not enter passwords, OTPs or card details anywhere reached from this content.",
                 "Report it to your IT/security team and to the impersonated organisation, then delete it.",
                 "If you already clicked or entered credentials: change that password immediately from a trusted device, "
                 "enable MFA, revoke active sessions and watch accounts for unusual activity.",
                 "Contact your bank at once if financial data was shared."],
    "SUSPICIOUS": ["Treat it as untrusted until verified through another channel.",
                   "Do not click links; type the organisation's known address into the browser yourself.",
                   "Contact the claimed sender using a phone number or site you already trust (not one in the message).",
                   "Ask your IT/security team if you are unsure."],
    "SAFE": ["Still check the sender address and be careful with unexpected requests.",
             "Hover over links to inspect their real destination before clicking.",
             "Keep MFA enabled on important accounts."],
}


def explanation_text(kind: str, label: str, ml_label: str, prob: float, indicators: list[dict], escalated: bool, reasons: list[str]) -> str:
    sev = [i for i in indicators if i["severity"] in ("high", "medium")]
    parts = [f"The trained {'URL' if kind == 'url' else 'email/SMS'} model estimates a {prob*100:.1f}% probability that this content is malicious, "
             f"which maps to **{ml_label}**."]
    if sev:
        parts.append("Notable indicators: " + "; ".join(i["indicator"].lower() for i in sev[:5]) + ".")
    else:
        parts.append("No strong rule-based phishing indicators were detected.")
    if escalated:
        parts.append(f"Because of the rule-based indicators ({' '.join(reasons)}), the final verdict was raised from {ml_label} to **{label}**.")
    parts.append("This is a probabilistic assessment, not proof: a low score is not a guarantee of safety and a high score should be verified.")
    return " ".join(parts)


def esc(s: str) -> str:
    return _html.escape(s or "", quote=True)
