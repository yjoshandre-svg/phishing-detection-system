"""Train, compare, select and save the email/SMS and URL models.

Run:  python -m src.model_training

Everything reported is produced by this script from the real datasets in
``datasets/``. Nothing is hard-coded. Methodology:

* 60 / 20 / 20 train / validation / test split.
* Model selection uses VALIDATION F1 only; the TEST set is used once, for the
  final report of the selected model (and for the comparison table).
* URL split is grouped by registered domain, so the same domain never appears
  in both train and test (prevents inflated scores from memorised domains).
* The binary classifier's probability is mapped to SAFE / SUSPICIOUS / PHISHING
  with two thresholds chosen on the validation set (see evaluation.select_thresholds).
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.naive_bayes import GaussianNB, MultinomialNB
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src import config as C
from src.evaluation import (
    binary_metrics, plot_comparison, plot_confusion, report_text,
    select_thresholds, three_tier_summary,
)
from src.feature_extraction import MODEL_FEATURES, ALL_FEATURES, registered_domain, url_features
from src.preprocessing import clean_text, combine_subject_body

RS = C.RANDOM_STATE


def _sha(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


# --------------------------------------------------------------------------- #
# Email / SMS
# --------------------------------------------------------------------------- #
def load_text_data() -> pd.DataFrame:
    enron = pd.read_csv(C.DATASET_DIR / "emails" / "enron_spam_data.csv")
    enron["text"] = [combine_subject_body(s, m) for s, m in zip(enron["Subject"], enron["Message"])]
    enron = enron[enron["Message"].notna()]
    emails = pd.DataFrame({
        "text": enron["text"], "label": (enron["Spam/Ham"] == "spam").astype(int), "source": "email_enron",
    })
    sms = pd.read_csv(C.DATASET_DIR / "messages" / "sms.tsv", sep="\t", header=None, names=["lab", "text"])
    sms = pd.DataFrame({"text": sms["text"], "label": (sms["lab"] == "spam").astype(int), "source": "sms_uci"})
    df = pd.concat([emails, sms], ignore_index=True)
    df["clean"] = df["text"].map(clean_text)
    df = df[df["clean"].str.len() > 3]
    before = len(df)
    df = df.drop_duplicates(subset="clean").reset_index(drop=True)  # no train/test leakage via duplicates
    print(f"[text] {before} rows -> {len(df)} after de-duplication")
    return df


def train_text_models() -> dict:
    df = load_text_data()
    strat = df["source"] + "_" + df["label"].astype(str)
    tr, tmp = train_test_split(df, test_size=0.4, random_state=RS, stratify=strat)
    va, te = train_test_split(tmp, test_size=0.5, random_state=RS, stratify=(tmp["source"] + "_" + tmp["label"].astype(str)))

    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_df=0.9, max_features=20000, sublinear_tf=True)
    Xtr = vec.fit_transform(tr["clean"])  # fit on TRAIN only
    Xva, Xte = vec.transform(va["clean"]), vec.transform(te["clean"])

    models = {
        "Logistic Regression": LogisticRegression(max_iter=2000, C=5.0, class_weight="balanced", random_state=RS),
        "Multinomial Naive Bayes": MultinomialNB(alpha=0.1),
        "Random Forest": RandomForestClassifier(n_estimators=200, n_jobs=2, class_weight="balanced_subsample", random_state=RS),
    }
    val_res, test_res, fitted, times = {}, {}, {}, {}
    for name, m in models.items():
        t0 = time.time(); m.fit(Xtr, tr["label"]); times[name] = round(time.time() - t0, 1)
        pv, pt = m.predict_proba(Xva)[:, 1], m.predict_proba(Xte)[:, 1]
        val_res[name] = binary_metrics(va["label"], (pv >= 0.5).astype(int), pv)
        test_res[name] = binary_metrics(te["label"], (pt >= 0.5).astype(int), pt)
        fitted[name] = m
        print(f"[text] {name:26s} val F1={val_res[name]['f1']:.4f}  test F1={test_res[name]['f1']:.4f}  ({times[name]}s)")

    best = max(val_res, key=lambda k: val_res[k]["f1"])  # selection on VALIDATION only
    model = fitted[best]
    pv = model.predict_proba(Xva)[:, 1]; pt = model.predict_proba(Xte)[:, 1]
    t_low, t_high = select_thresholds(va["label"], pv)
    tiers = three_tier_summary(te["label"], pt, t_low, t_high)
    yhat = (pt >= 0.5).astype(int)
    per_source = {}
    for s in te["source"].unique():
        mask = (te["source"] == s).values
        per_source[s] = binary_metrics(te["label"].values[mask], yhat[mask], pt[mask]) | {"n_test": int(mask.sum())}

    joblib.dump(model, C.EMAIL_MODEL_PATH)
    joblib.dump(vec, C.EMAIL_VECTORIZER_PATH)
    plot_confusion(test_res[best]["confusion_matrix"], f"Email/SMS – {best} (test)", C.VIZ_DIR / "email_confusion_matrix.png")
    plot_comparison(test_res, "Email/SMS model comparison (test set)", C.VIZ_DIR / "email_model_comparison.png")

    out = {
        "selected_model": best,
        "selection_rule": "highest validation F1 at probability threshold 0.5",
        "validation": val_res, "test": test_res, "train_seconds": times,
        "test_classification_report": report_text(te["label"], yhat, ("legitimate", "spam/phishing")),
        "three_tier": tiers, "per_source_test": per_source,
        "thresholds": {"safe_below": t_low, "phishing_at_or_above": t_high},
        "dataset": {
            "rows_after_dedup": int(len(df)),
            "by_source": df["source"].value_counts().to_dict(),
            "label_balance": {"legitimate": int((df.label == 0).sum()), "malicious": int((df.label == 1).sum())},
            "split": {"train": len(tr), "validation": len(va), "test": len(te)},
        },
        "tfidf": {"ngram_range": [1, 2], "min_df": 3, "max_df": 0.9, "max_features": 20000,
                  "vocabulary_size": len(vec.vocabulary_)},
    }
    # top terms (interpretability) for logistic regression if available
    lr = fitted["Logistic Regression"]
    terms = np.array(vec.get_feature_names_out())
    order = np.argsort(lr.coef_[0])
    out["top_terms"] = {"legitimate": terms[order[:20]].tolist(), "malicious": terms[order[-20:][::-1]].tolist()}
    return out


# --------------------------------------------------------------------------- #
# URLs
# --------------------------------------------------------------------------- #
def load_url_data() -> pd.DataFrame:
    benign = pd.read_csv(C.DATASET_DIR / "urls" / "benign_list.csv", header=None, names=["url"], on_bad_lines="skip")
    phish = pd.read_csv(C.DATASET_DIR / "urls" / "phishtank_online_valid.csv", usecols=["url"])
    dom = pd.read_csv(C.DATASET_DIR / "urls" / "top_domains.txt", header=None, names=["d"]).d.astype(str)
    # The scraped benign list consists only of deep links (min. length 83). To avoid a
    # "short URL => phishing" artefact, add plain root URLs of popular sites (sampled
    # from ranks 1..100,000 of a public top-domains list).
    roots = dom.iloc[:100000].sample(12000, random_state=RS)
    roots = pd.DataFrame({"url": ["https://" + d + "/" if i % 2 else "http://www." + d for i, d in enumerate(roots)]})
    # Coverage fix (found during testing): the sources above contain NO legitimate URL that is both short
    # and has a path, while ~52% of PhishTank URLs are exactly that, so a model trained on them learns
    # "short URL with a path => phishing" and flags python.org/downloads. Two additions:
    #  (a) Citizen Lab global test list: real URLs of mainstream sites, many short with paths;
    #  (b) path-truncated prefixes of REAL benign deep links (host + first 1-2 path segments, query removed).
    cl = pd.read_csv(C.DATASET_DIR / "urls" / "citizenlab_global.csv", usecols=["url"]).dropna()
    cl = cl[cl["url"].str.match(r"^https?://", na=False)]
    trunc = benign.sample(frac=0.35, random_state=RS).copy()
    def _trunc(u, k):
        m = re.match(r"^(https?://[^/]+)((?:/[^/?#]*)*)", u)
        if not m:
            return None
        segs = [x for x in m.group(2).split("/") if x][:k]
        return m.group(1) + ("/" + "/".join(segs) if segs else "/")
    rng = np.random.RandomState(RS)
    trunc["url"] = [_trunc(u, int(rng.choice([1, 2]))) for u in trunc["url"]]
    trunc = trunc.dropna()
    parts = [
        benign.assign(label=0, source="benign_deep_links"),
        roots.assign(label=0, source="top_domain_roots"),
        cl.assign(label=0, source="citizenlab_test_list"),
        trunc.assign(label=0, source="benign_truncated"),
        phish.assign(label=1, source="phishtank_2008_2020"),
    ]
    df = pd.concat(parts, ignore_index=True).dropna()
    df["url"] = df["url"].astype(str).str.strip()
    df = df.drop_duplicates(subset="url")
    # drop rows that cannot be parsed
    feats, keep = [], []
    for i, u in enumerate(df["url"]):
        try:
            feats.append(url_features(u)); keep.append(i)
        except Exception:
            pass
    df = df.iloc[keep].reset_index(drop=True)
    F = pd.DataFrame(feats)
    df = pd.concat([df, F], axis=1)
    df["group"] = df["url"].map(registered_domain)
    # a registered domain appearing with BOTH labels (e.g. blogspot.com) is kept; grouping handles leakage
    print(f"[url] {len(df)} URLs; {df.label.sum()} phishing / {(df.label==0).sum()} legitimate; {df.group.nunique()} domains")
    return df


def _group_split(df, test_size, seed):
    gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    a, b = next(gss.split(df, df["label"], df["group"]))
    return df.iloc[a], df.iloc[b]


def train_url_models() -> dict:
    df = load_url_data()
    # A single grouped validation split proved too noisy (one split received ~600 phishing URLs
    # hosted on google.com/googleapis.com, another received none). So for URLs, model selection and
    # threshold choice use 5-fold GroupKFold cross-validation on the 80% train+validation portion;
    # the 20% domain-disjoint test set is touched once, at the end.
    trainval, te = _group_split(df, 0.2, RS)
    tr = trainval.reset_index(drop=True)
    models = {
        "Logistic Regression": Pipeline([("sc", StandardScaler()), ("m", LogisticRegression(max_iter=3000, C=1.0, class_weight="balanced", random_state=RS))]),
        "Gaussian Naive Bayes": Pipeline([("sc", StandardScaler()), ("m", GaussianNB())]),
        "Random Forest": RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=2, class_weight="balanced_subsample", random_state=RS),
    }
    from sklearn.base import clone
    from sklearn.model_selection import GroupKFold, cross_val_predict
    Xtr, Xte = tr[MODEL_FEATURES], te[MODEL_FEATURES]
    cv = GroupKFold(n_splits=5)
    val_res, test_res, fitted, times, oof = {}, {}, {}, {}, {}
    for name, m in models.items():
        t0 = time.time()
        oof[name] = cross_val_predict(clone(m), Xtr, tr["label"], groups=tr["group"], cv=cv, method="predict_proba")[:, 1]
        val_res[name] = binary_metrics(tr["label"], (oof[name] >= 0.5).astype(int), oof[name])
        m.fit(Xtr, tr["label"]); times[name] = round(time.time() - t0, 1)
        pt = m.predict_proba(Xte)[:, 1]
        test_res[name] = binary_metrics(te["label"], (pt >= 0.5).astype(int), pt)
        fitted[name] = m
        print(f"[url]  {name:26s} 5-fold CV F1={val_res[name]['f1']:.4f}  test F1={test_res[name]['f1']:.4f}  ({times[name]}s)")

    best = max(val_res, key=lambda k: val_res[k]["f1"])  # selection on cross-validated F1 only
    model = fitted[best]
    pt = model.predict_proba(Xte)[:, 1]
    t_low, t_high = select_thresholds(tr["label"], oof[best])  # thresholds from out-of-fold probabilities
    tiers = three_tier_summary(te["label"], pt, t_low, t_high)
    yhat = (pt >= 0.5).astype(int)

    # Ablation: does including the HTTPS flag change results? (justifies excluding it)
    rf_https = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=2, class_weight="balanced_subsample", random_state=RS)
    rf_https.fit(tr[ALL_FEATURES], tr["label"])
    ph = rf_https.predict_proba(te[ALL_FEATURES])[:, 1]
    no_rank = [f for f in MODEL_FEATURES if f != "domain_rank_bucket"]
    rf_nr = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=2, class_weight="balanced_subsample", random_state=RS)
    rf_nr.fit(tr[no_rank], tr["label"]); pn = rf_nr.predict_proba(te[no_rank])[:, 1]
    ablation = {"random_forest_without_reputation_feature_test": binary_metrics(te["label"], (pn >= 0.5).astype(int), pn),
                "random_forest_with_https_feature_test": binary_metrics(te["label"], (ph >= 0.5).astype(int), ph),
                "https_share": {"legitimate": float(df[df.label == 0].https.mean()), "phishing": float(df[df.label == 1].https.mean())}}

    # Per-source recall/specificity on test
    per_source = {}
    for s in te["source"].unique():
        mask = (te["source"] == s).values
        per_source[s] = {"n_test": int(mask.sum()), "predicted_phishing_rate": float(yhat[mask].mean())}

    # Bias check: performance inside URL-length buckets (length is the strongest confound between sources)
    buckets = {}
    bins = [(0, 40), (40, 80), (80, 120), (120, 10**6)]
    for lo, hi in bins:
        mask = ((te["url_length"] >= lo) & (te["url_length"] < hi)).values
        yl = te["label"].values[mask]
        row = {"n_test": int(mask.sum()), "n_legit": int((yl == 0).sum()), "n_phishing": int((yl == 1).sum())}
        if (yl == 0).sum():
            row["specificity"] = float((yhat[mask][yl == 0] == 0).mean())
        if (yl == 1).sum():
            row["recall"] = float((yhat[mask][yl == 1] == 1).mean())
        buckets[f"{lo}-{hi if hi < 10**6 else 'inf'}"] = row

    imp = None
    if hasattr(fitted["Random Forest"], "feature_importances_"):
        imp = dict(sorted(zip(MODEL_FEATURES, map(float, fitted["Random Forest"].feature_importances_)), key=lambda x: -x[1]))

    joblib.dump(model, C.URL_MODEL_PATH)
    plot_confusion(test_res[best]["confusion_matrix"], f"URL – {best} (test)", C.VIZ_DIR / "url_confusion_matrix.png")
    plot_comparison(test_res, "URL model comparison (test set)", C.VIZ_DIR / "url_model_comparison.png")
    return {
        "selected_model": best, "selection_rule": "highest 5-fold GroupKFold (out-of-fold) F1 at probability threshold 0.5",
        "validation": val_res, "validation_note": "5-fold grouped cross-validation (out-of-fold) on the 80% train+validation portion",
        "test": test_res, "train_seconds": times,
        "test_classification_report": report_text(te["label"], yhat, ("legitimate", "phishing")),
        "three_tier": tiers, "thresholds": {"safe_below": t_low, "phishing_at_or_above": t_high},
        "per_source_test": per_source, "length_bucket_test": buckets, "https_ablation": ablation, "feature_importance_rf": imp,
        "features_used": MODEL_FEATURES,
        "dataset": {
            "rows": int(len(df)), "by_source": df["source"].value_counts().to_dict(),
            "label_balance": {"legitimate": int((df.label == 0).sum()), "phishing": int(df.label.sum())},
            "unique_registered_domains": int(df.group.nunique()),
            "split": {"train_plus_validation_cv": len(tr), "test": len(te)},
            "split_method": "GroupShuffleSplit (80/20) by registered domain for the test set; 5-fold GroupKFold CV inside the 80%",
        },
    }


def build_rank_file():
    """Ship the top-100k domain list with the models so inference needs no network or big file."""
    from src import feature_extraction as FE
    top = (C.DATASET_DIR / "urls" / "top_domains.txt").read_text().split()[:100000]
    (C.MODEL_DIR / "top_domains_100k.txt").write_text("\n".join(top))
    FE.reset_rank_cache()


def main():
    t0 = time.time()
    build_rank_file()
    email = train_text_models()
    url = train_url_models()
    meta = {
        "trained_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sklearn_version": sklearn.__version__, "random_state": RS,
        "total_training_seconds": round(time.time() - t0, 1),
        "email_model": {k: email[k] for k in ("selected_model", "thresholds", "dataset", "tfidf")}
                       | {"test_metrics": email["test"][email["selected_model"]]},
        "url_model": {k: url[k] for k in ("selected_model", "thresholds", "dataset", "features_used")}
                     | {"test_metrics": url["test"][url["selected_model"]]},
        "dataset_files_sha256_16": {
            str(p.relative_to(C.DATASET_DIR)): _sha(p) for p in sorted(C.DATASET_DIR.rglob("*.*")) if p.suffix in (".csv", ".tsv", ".txt")
        },
        "three_class_strategy": (
            "Both datasets are binary. A binary classifier gives P(malicious). SAFE if P < t_low, PHISHING if P >= t_high, "
            "otherwise SUSPICIOUS. t_low/t_high are chosen on the validation set so that auto-SAFE negative predictive value "
            "and PHISHING precision are each >= 0.99 where achievable. This is NOT a natively trained 3-class model."
        ),
    }
    (C.EVAL_DIR / "email_results.json").write_text(json.dumps(email, indent=2))
    (C.EVAL_DIR / "url_results.json").write_text(json.dumps(url, indent=2))
    C.METADATA_PATH.write_text(json.dumps(meta, indent=2))
    print(f"\nDone in {meta['total_training_seconds']}s. Saved models to {C.MODEL_DIR}")


if __name__ == "__main__":
    main()
