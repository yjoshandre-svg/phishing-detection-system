"""URL detection: static feature extraction + trained model. Never touches the network."""
from __future__ import annotations

from functools import lru_cache

import joblib
import numpy as np
import pandas as pd

from src import config as C
from src.evaluation import tier
from src.feature_extraction import MODEL_FEATURES, InvalidURL, describe_url_indicators, url_features, validate_url
from src import threat_analysis as TA


class ModelNotTrained(RuntimeError):
    pass


@lru_cache(maxsize=1)
def load():
    if not C.URL_MODEL_PATH.exists() or not C.METADATA_PATH.exists():
        raise ModelNotTrained("URL model not found. Run:  python -m src.model_training")
    import json
    meta = json.loads(C.METADATA_PATH.read_text())
    return joblib.load(C.URL_MODEL_PATH), meta["url_model"]["thresholds"], meta["url_model"]["selected_model"]


def ml_only(url: str) -> dict:
    model, th, name = load()
    f = url_features(url)
    X = pd.DataFrame([[f[k] for k in MODEL_FEATURES]], columns=MODEL_FEATURES)
    p = float(model.predict_proba(X)[0, 1])
    return {"ml_probability": p, "ml_label": tier(p, th["safe_below"], th["phishing_at_or_above"]), "model_name": name, "features": f}


def _url_floor(ind: list[dict], f: dict) -> tuple[str, list[str]]:
    high = [i for i in ind if i["severity"] == "high"]
    reasons = []
    if len(high) >= 2:
        return "PHISHING", ["Multiple high-severity URL indicators: " + ", ".join(i["indicator"].lower() for i in high[:3]) + "."]
    if f["has_ip"] or f["is_shortener"] or f["has_at"] or f["has_punycode"] or f["brand_in_subdomain_or_path"]:
        reasons.append("URL uses a structure that hides or imitates its destination (" + ", ".join(i["indicator"].lower() for i in high or ind[:1]) + ").")
        return "SUSPICIOUS", reasons
    return "SAFE", reasons


def analyze_url(url: str) -> dict:
    url = (url or "").strip()
    ok, reason = validate_url(url)
    if not ok:
        raise InvalidURL(reason)
    m = ml_only(url)
    ind = describe_url_indicators(url)
    floor, reasons = _url_floor(ind, m["features"])
    label = TA.combine(m["ml_label"], floor)
    escalated = label != m["ml_label"]
    n_high = sum(i["severity"] == "high" for i in ind)
    return {
        "kind": "url", "input": url, "label": label, "ml_label": m["ml_label"], "ml_probability": m["ml_probability"],
        "escalated": escalated, "escalation_reasons": reasons if escalated else [],
        "risk": TA.risk_level(label, m["ml_probability"], n_high),
        "indicators": ind, "features": m["features"], "model_name": m["model_name"],
        "explanation": TA.explanation_text("url", label, m["ml_label"], m["ml_probability"], ind, escalated, reasons),
        "consequences": TA.CONSEQUENCES["url"][label], "recommendations": TA.RECS[label],
        "links": [],
    }
