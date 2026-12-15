"""Email / SMS detection: preprocessing -> TF-IDF -> trained model -> rule-based explanation."""
from __future__ import annotations

import json
from functools import lru_cache

import joblib

from src import config as C
from src import threat_analysis as TA
from src import url_detector
from src.evaluation import tier
from src.preprocessing import clean_text


@lru_cache(maxsize=1)
def load():
    if not (C.EMAIL_MODEL_PATH.exists() and C.EMAIL_VECTORIZER_PATH.exists() and C.METADATA_PATH.exists()):
        raise url_detector.ModelNotTrained("Email model not found. Run:  python -m src.model_training")
    meta = json.loads(C.METADATA_PATH.read_text())["email_model"]
    return joblib.load(C.EMAIL_MODEL_PATH), joblib.load(C.EMAIL_VECTORIZER_PATH), meta["thresholds"], meta["selected_model"]


def ml_only(text: str) -> dict:
    model, vec, th, name = load()
    cleaned = clean_text(text)
    p = float(model.predict_proba(vec.transform([cleaned]))[0, 1]) if cleaned else 0.0
    return {"ml_probability": p, "ml_label": tier(p, th["safe_below"], th["phishing_at_or_above"]), "model_name": name, "cleaned": cleaned}


def _safe_url_score(u: str):
    try:
        return url_detector.ml_only(u)
    except Exception:
        return {"ml_label": "SAFE", "ml_probability": 0.0}


def analyze_text(text: str) -> dict:
    text = (text or "").strip()
    if not text:
        raise ValueError("Please enter some email or message text.")
    m = ml_only(text)
    links = TA.analyze_links(text, _safe_url_score)
    ind = TA.find_text_indicators(text) + TA.link_indicators(links)
    floor, reasons = TA.escalation_floor(ind)
    label = TA.combine(m["ml_label"], floor)
    escalated = label != m["ml_label"]
    n_high = sum(i["severity"] == "high" for i in ind)
    return {
        "kind": "text", "input": text, "label": label, "ml_label": m["ml_label"], "ml_probability": m["ml_probability"],
        "escalated": escalated, "escalation_reasons": reasons if escalated else [],
        "risk": TA.risk_level(label, m["ml_probability"], n_high),
        "indicators": ind, "links": links, "model_name": m["model_name"], "cleaned_preview": m["cleaned"][:300],
        "explanation": TA.explanation_text("text", label, m["ml_label"], m["ml_probability"], ind, escalated, reasons),
        "consequences": TA.CONSEQUENCES["text"][label], "recommendations": TA.RECS[label],
    }
