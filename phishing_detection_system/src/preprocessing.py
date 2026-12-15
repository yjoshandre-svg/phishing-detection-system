"""Text preprocessing for the email / SMS model.

The same ``clean_text`` function is used at training time and at prediction
time, so the saved TF-IDF vectorizer always sees identically-normalised input.
"""
from __future__ import annotations

import html
import re

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"')\]]+")
# Shortener links are often pasted without a scheme in SMS messages.
BARE_SHORT_RE = re.compile(
    r"(?i)\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|cutt\.ly|rb\.gy|"
    r"shorturl\.at|tiny\.cc|buff\.ly|rebrand\.ly|t\.ly|s\.id|lnkd\.in)/[^\s<>\"')\]]+"
)
EMAIL_RE = re.compile(r"(?i)\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
HTML_TAG_RE = re.compile(r"<[^>]+>")
MONEY_RE = re.compile(r"[$£€₱]\s?\d[\d,\.]*|\b\d[\d,\.]*\s?(?:usd|php|eur|gbp|dollars|pesos)\b", re.I)
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\-\s().]{7,}\d)(?!\w)")
LONGNUM_RE = re.compile(r"\b\d{5,}\b")
NUM_RE = re.compile(r"\b\d+\b")
WS_RE = re.compile(r"\s+")

MAX_CHARS = 5000  # emails are truncated; the signal is in the first part


def extract_urls(text: str) -> list[str]:
    """Return every URL-looking string in ``text`` (no network access)."""
    if not text:
        return []
    found = URL_RE.findall(text) + BARE_SHORT_RE.findall(text)
    seen, out = set(), []
    for u in found:
        u = u.rstrip(".,;:!?")
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def combine_subject_body(subject: str | None, body: str | None) -> str:
    return f"{subject or ''} . {body or ''}".strip()


def clean_text(text: str | None) -> str:
    """Normalise raw email/SMS text into a token-friendly string."""
    if not text or not isinstance(text, str):
        return ""
    t = text[:MAX_CHARS]
    t = html.unescape(t)
    t = HTML_TAG_RE.sub(" ", t)
    t = URL_RE.sub(" urltoken ", t)
    t = BARE_SHORT_RE.sub(" urltoken ", t)
    t = EMAIL_RE.sub(" emailtoken ", t)
    t = MONEY_RE.sub(" moneytoken ", t)
    t = PHONE_RE.sub(" phonetoken ", t)
    t = LONGNUM_RE.sub(" longnumtoken ", t)
    t = NUM_RE.sub(" numtoken ", t)
    t = t.lower()
    t = re.sub(r"[^a-z\s'!]", " ", t)  # keep '!' – exclamations are a spam signal
    t = WS_RE.sub(" ", t).strip()
    return t
