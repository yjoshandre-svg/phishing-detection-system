import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import config as C
from src import email_detector as E
from src import history

RANK = {"SAFE": 0, "SUSPICIOUS": 1, "PHISHING": 2}
CASES = {
    "legit_email": ("Hi Sarah, attached are the minutes from Tuesday's project meeting. Let me know if I missed anything. The next sync is Thursday at 2pm in room 4B. Thanks, Mark", "SAFE"),
    "credential_phish": ("Dear customer, your PayPal account has been suspended due to unusual activity. Please verify your password and login credentials immediately by clicking here: http://paypal-secure-login.example-verify.top/signin or your account will be closed.", "PHISHING"),
    "urgent_sms": ("URGENT: Your bank account will be locked within 24 hours. Act now to avoid penalties!", "AT_LEAST_SUSPICIOUS"),
    "short_url_sms": ("Package pending. Confirm your delivery details here: http://bit.ly/3xYzAbC", "AT_LEAST_SUSPICIOUS"),
    "legit_sms": ("Hey, are we still meeting at 6 for dinner? I'll be at the mall by 5:30.", "SAFE"),
}


@pytest.mark.parametrize("name", list(CASES))
def test_spec_scenarios(name):
    text, expected = CASES[name]
    r = E.analyze_text(text)
    if expected == "AT_LEAST_SUSPICIOUS":
        assert RANK[r["label"]] >= 1
    else:
        assert r["label"] == expected


def test_models_load_from_disk_and_metadata_matches():
    assert C.EMAIL_MODEL_PATH.exists() and C.EMAIL_VECTORIZER_PATH.exists() and C.URL_MODEL_PATH.exists()
    meta = json.loads(C.METADATA_PATH.read_text())
    assert meta["email_model"]["selected_model"] and meta["url_model"]["selected_model"]


def test_prediction_uses_trained_model_probabilities():
    spam = E.ml_only("WIN a FREE prize now!!! Click to claim your $1000 reward, text WIN to 80888")
    ham = E.ml_only("Please find the quarterly report attached for tomorrow's meeting.")
    assert spam["ml_probability"] > ham["ml_probability"] and 0 <= ham["ml_probability"] <= 1


def test_empty_input_rejected():
    with pytest.raises(ValueError):
        E.analyze_text("   ")


def test_final_never_below_ml():
    for t, _ in CASES.values():
        r = E.analyze_text(t)
        assert RANK[r["label"]] >= RANK[r["ml_label"]]


def test_warning_context_is_not_counted_as_credential_request():
    r = E.analyze_text("Reminder from IT: we will never ask you to share your password or verify your password by email.")
    cats = {i["category"] for i in r["indicators"]}
    assert "credential_request" not in cats


def test_html_link_mismatch_detected():
    r = E.analyze_text('Please <a href="http://evil-site.top/x">http://www.paypal.com/login</a> to review your statement.')
    assert any(i["category"] == "link_mismatch" for i in r["indicators"])


def test_result_contains_all_required_sections():
    r = E.analyze_text(CASES["credential_phish"][0])
    for k in ("label", "risk", "ml_probability", "indicators", "explanation", "consequences", "recommendations"):
        assert r[k]
    assert r["risk"] in ("Low", "Medium", "High", "Critical")


# ---------------------------------------------------------------- history
@pytest.fixture()
def tmp_history(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "HISTORY_DB", tmp_path / "h.db")
    return tmp_path


def test_history_add_redact_stats_clear(tmp_history):
    text = "Contact john.doe@example.com or +63 912 345 6789 about account 123456789 at http://evil.top/steal?id=1"
    r = E.analyze_text(text)
    history.add(r)
    df = history.all_rows()
    stored = df.iloc[0]["content"]
    assert "john.doe@example.com" not in stored and "123456789" not in stored and "steal" not in stored
    assert history.stats()["total"] == 1 and history.stats()["text"] == 1
    history.clear()
    assert history.stats()["total"] == 0


def test_url_history_redacts_path(tmp_history):
    from src import url_detector as U
    history.add(U.analyze_url("http://paypal.com.account-verify.top/webscr?cmd=_login&token=SECRET"))
    stored = history.all_rows().iloc[0]["content"]
    assert "SECRET" not in stored and "webscr" not in stored and "account-verify.top" in stored
