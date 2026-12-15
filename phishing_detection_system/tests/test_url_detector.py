import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import url_detector as U
from src.feature_extraction import InvalidURL, url_features, validate_url

RANK = {"SAFE": 0, "SUSPICIOUS": 1, "PHISHING": 2}


@pytest.mark.parametrize("bad", ["", "   ", "not a url", "http://", "localhost", "a b.com", "x" * 5000])
def test_invalid_urls_rejected(bad):
    assert validate_url(bad)[0] is False
    with pytest.raises(InvalidURL):
        U.analyze_url(bad)


def test_feature_extraction_basic():
    f = url_features("https://login.secure.bank.example.co.uk/a/b/c.php?x=1&y=2")
    assert f["https"] == 1 and f["n_subdomains"] == 3 and f["path_depth"] == 3 and f["n_params"] == 2 and f["has_ip"] == 0


def test_ip_shortener_at_punycode_features():
    assert url_features("http://192.168.1.1/login")["has_ip"] == 1
    assert url_features("https://bit.ly/abc")["is_shortener"] == 1
    assert url_features("http://user@evil.top/")["has_at"] == 1
    assert url_features("http://xn--pypal-4ve.com/")["has_punycode"] == 1
    assert url_features("http://paypal.com.verify-account.top/")["brand_in_subdomain_or_path"] == 1


def test_url_without_scheme_is_accepted():
    assert validate_url("example.com/path")[0]


def test_analysis_result_shape_and_workflow_fields():
    r = U.analyze_url("http://paypal.com.account-verify.top/webscr?cmd=_login")
    for k in ("label", "risk", "ml_probability", "ml_label", "indicators", "explanation", "consequences", "recommendations", "features"):
        assert k in r
    assert r["label"] in RANK and 0 <= r["ml_probability"] <= 1 and r["indicators"]


def test_final_verdict_never_lower_than_ml_verdict():
    for u in ["https://www.python.org/", "http://192.168.1.5/login", "https://bit.ly/x1", "http://secure-update-login.top/verify"]:
        r = U.analyze_url(u)
        assert RANK[r["label"]] >= RANK[r["ml_label"]]


def test_ip_and_shortener_are_at_least_suspicious():
    assert RANK[U.analyze_url("http://192.168.10.5/login/verify")["label"]] >= 1
    assert RANK[U.analyze_url("https://bit.ly/3xYzAbC")["label"]] >= 1


def test_legitimate_url_is_not_phishing():
    assert U.analyze_url("https://www.python.org/downloads/")["label"] != "PHISHING"


def test_brand_impersonation_is_phishing():
    assert U.analyze_url("http://paypal.com.account-verify.top/webscr?cmd=_login")["label"] == "PHISHING"


def test_heldout_phishtank_sample_recall():
    """Real PhishTank URLs from the held-out split: most must be flagged (SUSPICIOUS or PHISHING)."""
    sample = json.loads((ROOT / "tests" / "data" / "phishtank_heldout_sample.json").read_text())
    flagged = sum(RANK[U.analyze_url(r["url"])["label"]] >= 1 for r in sample)
    assert flagged / len(sample) >= 0.8, f"only {flagged}/{len(sample)} flagged"


def test_url_modules_never_touch_the_network():
    """Static guarantee: no networking imports or calls in the detection code path."""
    banned = ("import requests", "urllib.request", "urlopen", "import socket", "http.client", "httpx", "aiohttp", "webbrowser", "subprocess")
    for f in ("feature_extraction.py", "url_detector.py", "email_detector.py", "threat_analysis.py", "preprocessing.py"):
        src = (ROOT / "src" / f).read_text()
        for b in banned:
            assert b not in src, f"{f} contains {b}"
