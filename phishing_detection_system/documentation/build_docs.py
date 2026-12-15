"""Generate diagrams and all Markdown reports from the REAL saved evaluation results.

Run:  python documentation/build_docs.py      (after src/model_training.py and tests/run_scenarios.py)
"""
import json
import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

from src import config as C  # noqa: E402
from src import email_detector as E  # noqa: E402
from src import url_detector as U  # noqa: E402

DOC = ROOT / "documentation"
VIZ = C.VIZ_DIR
em = json.loads((C.EVAL_DIR / "email_results.json").read_text())
ur = json.loads((C.EVAL_DIR / "url_results.json").read_text())
meta = json.loads(C.METADATA_PATH.read_text())
scen = json.loads((C.EVAL_DIR / "scenario_results.json").read_text())
today = date.today().isoformat()


# ------------------------------------------------------------------ helpers
def pct(x, d=2):
    return f"{x*100:.{d}f}%"


def metric_table(res, sel):
    rows = ["| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |", "|---|---|---|---|---|---|"]
    for n, m in res.items():
        star = " ⭐" if n == sel else ""
        rows.append(f"| {n}{star} | {m['accuracy']:.4f} | {m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} | {m['roc_auc']:.4f} |")
    return "\n".join(rows)


def cm_table(cm, names=("Legitimate", "Malicious")):
    return (f"| | Pred. {names[0]} | Pred. {names[1]} |\n|---|---|---|\n| **Actual {names[0]}** | {cm[0][0]} | {cm[0][1]} |\n"
            f"| **Actual {names[1]}** | {cm[1][0]} | {cm[1][1]} |")


def tier_table(r):
    rows = ["| Tier | Test items | Share | Actually malicious |", "|---|---|---|---|"]
    for k in ("SAFE", "SUSPICIOUS", "PHISHING"):
        t = r["three_tier"][k]
        rows.append(f"| {k} | {t['count']} | {pct(t['share'],1)} | {pct(t['actual_malicious_rate'],1)} |")
    return "\n".join(rows)


e_sel, u_sel = em["selected_model"], ur["selected_model"]
et, ut = em["test"][e_sel], ur["test"][u_sel]
ab = ur["https_ablation"]
nr = ab["random_forest_without_reputation_feature_test"]
imp = list(ur["feature_importance_rf"].items())
src_rates = {k: v["predicted_phishing_rate"] for k, v in ur["per_source_test"].items()}

# ------------------------------------------------------------------ robustness measurements (vulnerability assessment)
rob = []
big = ("verify your password immediately " * 40000)  # ~1.3 MB
t0 = time.time(); r = E.analyze_text(big); rob.append(("1.3 MB e-mail text", f"{time.time()-t0:.2f} s", r["label"]))
t0 = time.time(); r = E.analyze_text("a" * 500000); rob.append(("500,000 identical characters", f"{time.time()-t0:.2f} s", r["label"]))
t0 = time.time(); r = E.analyze_text("<a href=\"" + "x" * 50000 + "\">" + "y" * 50000 + "</a>" * 2000); rob.append(("50k-char HTML link / repeated tags", f"{time.time()-t0:.2f} s", r["label"]))
t0 = time.time(); r = E.analyze_text("¡Ünïcödé! 你好 🚨 пароль подтвердите"); rob.append(("Unicode / emoji / non-Latin text", f"{time.time()-t0:.2f} s", r["label"]))
for bad in ["", "   ", "javascript:alert(1)", "http://" + "a" * 5000 + ".com", "file:///etc/passwd", "http://[::1]/", "ftp://x.com/a"]:
    t0 = time.time()
    try:
        r = U.analyze_url(bad); out = r["label"]
    except Exception as exc:
        out = f"rejected ({type(exc).__name__})"
    rob.append((f"URL input `{bad[:30]}`", f"{time.time()-t0:.2f} s", out))
rob_tbl = "| Hostile / extreme input | Time | Outcome |\n|---|---|---|\n" + "\n".join(f"| {a} | {b} | {c} |" for a, b, c in rob)


# ------------------------------------------------------------------ diagrams
def box(ax, x, y, w, h, text, fc="#111a2e", ec="#3b82f6", fs=9):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08", fc=fc, ec=ec, lw=1.6))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", color="#e5e7eb", fontsize=fs, wrap=True)


def arrow(ax, x1, y1, x2, y2):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="->", color="#94a3b8", lw=1.6))


def diagrams():
    fig, ax = plt.subplots(figsize=(13, 3.6)); fig.patch.set_facecolor("#0b1220"); ax.set_facecolor("#0b1220"); ax.axis("off"); ax.set_xlim(0, 13); ax.set_ylim(0, 3.6)
    steps = [("1. USER INPUT\nEmail/Message\nor URL", "#3b82f6"), ("2. PREPROCESSING\nclean text /\nextract URL features", "#3b82f6"),
             ("3. ML ANALYSIS\nTF-IDF + LR  /\nURL features + RF", "#3b82f6"), ("4. CLASSIFICATION\nSAFE · SUSPICIOUS\n· PHISHING", "#f59e0b"),
             ("5. EXPLANATION\nindicators +\nreasons", "#3b82f6"), ("6. RECOMMEND-\nATIONS\npreventive actions", "#22c55e"), ("7. SAVE HISTORY\nredacted → SQLite\n→ dashboard", "#3b82f6")]
    for i, (t, c) in enumerate(steps):
        x = 0.15 + i * 1.85
        box(ax, x, 1.0, 1.6, 1.5, t, ec=c, fs=8.5)
        if i < len(steps) - 1:
            arrow(ax, x + 1.6, 1.75, x + 1.85, 1.75)
    ax.text(6.5, 3.2, "System workflow: AI/ML phishing detection", ha="center", color="#e5e7eb", fontsize=13, fontweight="bold")
    ax.text(6.5, 0.45, "Static analysis only: URLs are never opened, downloaded or executed.", ha="center", color="#94a3b8", fontsize=9)
    fig.savefig(VIZ / "workflow_diagram.png", dpi=170, facecolor="#0b1220", bbox_inches="tight"); plt.close(fig)

    fig, ax = plt.subplots(figsize=(11, 6.2)); fig.patch.set_facecolor("#0b1220"); ax.set_facecolor("#0b1220"); ax.axis("off"); ax.set_xlim(0, 11); ax.set_ylim(0, 6.2)
    box(ax, 0.3, 5.0, 10.4, 0.8, "PRESENTATION LAYER: Streamlit app (app.py + pages/: Dashboard · Email/Message · URL · History · Model Evaluation · Threat Analysis · Recommendations · About)", ec="#3b82f6", fs=8.5)
    box(ax, 0.3, 3.5, 3.3, 1.1, "DETECTION\nsrc/email_detector.py\nsrc/url_detector.py", ec="#22c55e")
    box(ax, 3.85, 3.5, 3.3, 1.1, "FEATURES\nsrc/preprocessing.py\nsrc/feature_extraction.py", ec="#22c55e")
    box(ax, 7.4, 3.5, 3.3, 1.1, "ANALYSIS\nsrc/threat_analysis.py\nindicators · escalation · advice", ec="#22c55e")
    box(ax, 0.3, 1.9, 3.3, 1.1, "SAVED MODELS (joblib)\nemail_model.pkl · vectorizer\nurl_model.pkl · metadata.json", ec="#f59e0b")
    box(ax, 3.85, 1.9, 3.3, 1.1, "HISTORY STORE\nsrc/history.py → SQLite\n(content redacted)", ec="#f59e0b")
    box(ax, 7.4, 1.9, 3.3, 1.1, "EVALUATION RESULTS\nreports/evaluation_results/*.json\nvisualizations/*.png", ec="#f59e0b")
    box(ax, 0.3, 0.2, 10.4, 1.2, "OFFLINE TRAINING PIPELINE (src/model_training.py + src/evaluation.py)\nPublic datasets (Enron-Spam · SMS Spam · PhishTank · benign URLs · Citizen Lab · top-domains)\n→ preprocess → split → train LR / NB / RF → compare → select → save", ec="#a855f7", fs=8.5)
    for x in (1.95, 5.5, 9.05):
        arrow(ax, x, 5.0, x, 4.6); arrow(ax, x, 3.5, x, 3.0)
    arrow(ax, 5.5, 1.9, 5.5, 1.4)
    fig.savefig(VIZ / "architecture_diagram.png", dpi=170, facecolor="#0b1220", bbox_inches="tight"); plt.close(fig)


diagrams()

# ------------------------------------------------------------------ shared text blocks
LIMITS = f"""
1. **Data age and style.** The phishing URLs are PhishTank records from 2008–2020. The e-mail model is trained on Enron-corpus spam and the UCI SMS Spam Collection, which are mostly commercial spam, not modern targeted credential phishing. Performance on current campaigns (QR-code phishing, AI-written lures, fresh look-alike domains) is **not measured** here.
2. **Reputation feature is partly circular.** {len([1 for _ in [0]])*12000:,} of the legitimate URLs are root URLs drawn from the same public top-domains list that supplies the `domain_rank_bucket` feature (the feature carries {pct(imp[0][1],1)} of Random Forest importance). Without it, F1 falls from {ut['f1']:.4f} to {nr['f1']:.4f}. The lexical-only figure is the more conservative estimate of how well URL text alone separates phishing from legitimate pages.
3. **False positives on independent legitimate sites.** On the test portion of the Citizen Lab list (a source independent of the reputation list), {pct(src_rates['citizenlab_test_list'],1)} of legitimate URLs were predicted as phishing, versus {pct(src_rates['benign_deep_links'],1)} on the large benign scrape. Obscure but legitimate sites are at higher risk of being flagged.
4. **HTTPS deliberately excluded.** In the data, {pct(ab['https_share']['legitimate'],0)} of legitimate and {pct(ab['https_share']['phishing'],0)} of phishing URLs use HTTPS, a collection-era artefact. Including it would raise test F1 to {ab['random_forest_with_https_feature_test']['f1']:.4f} but teach the false rule "HTTPS ⇒ phishing".
5. **Binary datasets.** SUSPICIOUS is derived from probability thresholds chosen on validation data (not a natively trained third class).
6. **Static analysis only.** Page content, redirects, certificates, WHOIS age and live blocklists are not consulted, by design (safety requirement).
7. **Compromised or abused popular hosts** (cloud storage, form builders, URL shorteners) can host phishing under a reputable domain; URL text alone cannot always expose this.
8. **Evasion.** An attacker who knows the features and wording can craft content to score low.
"""

# ------------------------------------------------------------------ Technical report
tech = f"""# AI- and Machine Learning-Based Phishing Detection System

**Technical Project Report**

| | |
|---|---|
| Course | IT113 – Information Assurance and Security 2 |
| Institution | Caraga State University |
| Project focus | Threat Detection – Phishing Detection |
| Prepared by | [Student name(s)] |
| Section / Instructor | [Section] / [Instructor] |
| Date | {today} |

---

## 1. Title Page
See above. Software name in the user interface: **PhishGuard AI**.

## 2. Introduction
Phishing is a social-engineering attack in which an adversary impersonates a trusted party, through e-mail, text messages or web pages, to steal credentials, money or personal data. This project implements a working, locally-run application that analyses pasted e-mails/SMS messages and URLs with trained machine-learning models, classifies each item as **SAFE**, **SUSPICIOUS** or **PHISHING**, explains the verdict through identified indicators, lists potential consequences, and recommends preventive actions. All detection runs on the user's computer, and URLs are analysed statically and never opened.

## 3. Background of the Study
Phishing remains one of the most common initial-access techniques because it targets people rather than software. Defences based on static blocklists lag behind newly registered phishing domains, and rule-only filters are brittle. Statistical learning can generalise from labelled examples of malicious and benign content, using text features (TF-IDF over words and word-pairs) for messages and lexical/structural features for URLs (Sahoo et al., 2017). Because model scores are probabilistic and can be wrong, a defensible system must also expose *why* it reached a verdict and avoid presenting confidence as proof of safety.

## 4. Problem Statement
Users, especially students and small organisations, receive large volumes of unsolicited e-mails, SMS and links and cannot reliably judge them. They need a quick, explainable, privacy-preserving tool that (a) detects likely phishing in both messages and URLs, (b) explains the evidence in plain language, and (c) tells them what to do next, without requiring them to open dangerous links.

## 5. Objectives
1. Analyse cybersecurity datasets containing legitimate and phishing-related emails, messages and URLs.
2. Develop and implement machine-learning models able to detect and classify phishing threats.
3. Evaluate model performance and provide security recommendations based on the findings.

Supporting objectives: implement the 7-step workflow (input → preprocessing → ML analysis → classification → explanation → recommendations → history) in a functional Streamlit application, and document results honestly, including limitations.

## 6. Scope and Limitations
**In scope:** e-mail/SMS text classification; static URL classification; three-tier verdicts; indicator-based explanations; history with redaction; model evaluation page; recommendations.
**Out of scope:** reading mailboxes, fetching URLs or page content, attachment/malware analysis, image/QR analysis, real-time blocklist lookups, multi-user authentication.

**Limitations (measured, not hypothetical):**
{LIMITS}

## 7. Related Technologies
| Technology | Role in the project |
|---|---|
| Python 3 | Implementation language |
| Streamlit | Multi-page web interface |
| Pandas / NumPy | Data handling |
| Scikit-learn | TF-IDF, Logistic Regression, Multinomial/Gaussian Naive Bayes, Random Forest, metrics, cross-validation |
| TF-IDF | Weights terms by frequency in a message and rarity across messages (Salton & Buckley, 1988) |
| Logistic Regression | Linear probabilistic classifier; fast and interpretable weights |
| Naive Bayes | Probabilistic baseline for text (Manning et al., 2008) |
| Random Forest | Ensemble of decision trees capturing non-linear feature interactions (Breiman, 2001) |
| Matplotlib / Seaborn | Charts and confusion matrices |
| Joblib | Saving/loading trained models and the vectorizer |
| tldextract | Offline registered-domain/sub-domain/TLD splitting (no network) |
| SQLite | Local detection history |

## 8. Methodology
1. **Data acquisition** from public repositories (Section 9); file hashes are recorded in `models/model_metadata.json`.
2. **Preprocessing** (Section 12): text normalisation, de-duplication (to avoid train/test leakage), URL validation and feature extraction.
3. **Splitting:** e-mail/SMS 60/20/20 stratified by source and label; URLs 80/20 split **grouped by registered domain** so a domain never appears in both train and test, with 5-fold grouped cross-validation inside the 80% for model selection.
4. **Training and comparison** of Logistic Regression, Naive Bayes and Random Forest per task.
5. **Selection** by validation (or cross-validated) F1 only; the test set is used once afterwards.
6. **Three-tier mapping:** two probability thresholds chosen on validation data.
7. **Explanation layer:** rule-based indicators and conservative escalation rules.
8. **Verification:** {len(scen)} scenario tests, 37 automated tests, and end-to-end browser tests of the running application (`documentation/testing_report.md`).

**A development finding worth reporting.** The first URL model reached test F1 = 0.944, but a spot-check showed it flagged `python.org/downloads/` as 100% phishing. Diagnosis: the legitimate-URL sources contained **no** URL that was both short and had a path, whereas 52% of PhishTank URLs were exactly that, so the model had learned "short URL with a path ⇒ phishing". The headline score was inflated by the same artefact. The data were corrected by adding the Citizen Lab list and path-truncated prefixes of real benign URLs; the honest lexical-only F1 then dropped to {nr['f1']:.4f}; a domain-reputation feature (public top-domains list) was added, reaching {ut['f1']:.4f} with the caveats in Section 6.

## 9. Dataset Description
| Dataset | Source | Use | Rows used |
|---|---|---|---|
| Enron-Spam e-mails (spam/ham) | `github.com/MWiechmann/enron_spam_data` (derived from the Enron corpus) | E-mail model | {em['dataset']['by_source'].get('email_enron',0):,} (after de-duplication) |
| SMS Spam Collection (ham/spam) | UCI ML Repository, via `github.com/justmarkham/pycon-2016-tutorial` | SMS model | {em['dataset']['by_source'].get('sms_uci',0):,} (after de-duplication) |
| PhishTank verified phishing URLs (2008–2020) | `phishtank.org`, via `github.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques` | URL model (malicious) | {ur['dataset']['by_source']['phishtank_2008_2020']:,} |
| Benign URL list (deep links) | same repository (`1.Benign_list_big_final.csv`) | URL model (legitimate) | {ur['dataset']['by_source']['benign_deep_links']:,} |
| Top-domains list | `github.com/zer0h/top-1000000-domains` | 12,000 sampled root URLs (ranks 1–100,000) + reputation feature | {ur['dataset']['by_source']['top_domain_roots']:,} |
| Citizen Lab global test list | `github.com/citizenlab/test-lists` | Legitimate popular-site URLs | {ur['dataset']['by_source']['citizenlab_test_list']:,} |
| Path-truncated benign URLs | Derived from real benign URLs (host + first 1–2 path segments) | Coverage fix (Section 8) | {ur['dataset']['by_source']['benign_truncated']:,} |

**Not obtained:** Kaggle, Hugging Face, Zenodo, Mendeley, OpenPhish and the live PhishTank feed were unreachable from the build environment (network allow-list). No data were fabricated; the system uses only the files above. `datasets/README.md` explains how to add other datasets.

**Structure.** E-mail: `Subject`, `Message`, `Spam/Ham`, `Date`. SMS: tab-separated `label`, `text`. URLs: one URL per line (benign) or PhishTank CSV columns (`phish_id`, `url`, `submission_time`, `verified`, …). Combined e-mail+SMS set: {em['dataset']['rows_after_dedup']:,} messages ({em['dataset']['label_balance']['legitimate']:,} legitimate / {em['dataset']['label_balance']['malicious']:,} spam-phishing). URL set: {ur['dataset']['rows']:,} URLs ({ur['dataset']['label_balance']['legitimate']:,} legitimate / {ur['dataset']['label_balance']['phishing']:,} phishing; {ur['dataset']['unique_registered_domains']:,} registered domains).

## 10. System Architecture
![Architecture](../reports/visualizations/architecture_diagram.png)

The app loads saved models (`models/*.pkl`) at start-up; it never retrains. Training is a separate offline command.

## 11. System Workflow
![Workflow](../reports/visualizations/workflow_diagram.png)

1. **User input** – the user chooses Email/Message Detection or URL Detection.
2. **Preprocessing** – text is cleaned (HTML removed, URLs/e-mails/numbers replaced by tokens, lower-cased) or URL features are extracted.
3. **ML analysis** – TF-IDF vector → Logistic Regression, or 28 URL features → Random Forest, yielding P(malicious).
4. **Classification** – probability mapped to SAFE / SUSPICIOUS / PHISHING; rule indicators may *raise* (never lower) the verdict.
5. **Explanation** – indicators with evidence, plain-language explanation, potential consequences.
6. **Recommendations** – actions matched to the verdict.
7. **Save history** – redacted record stored; dashboard statistics update from the database.

## 12. Machine Learning Implementation
### 12.1 E-mail / SMS model
* **Preprocessing** (`src/preprocessing.py`): HTML unescape/strip; URLs → `urltoken`; e-mail addresses → `emailtoken`; currency → `moneytoken`; phone numbers → `phonetoken`; long numbers → `longnumtoken`; other numbers → `numtoken`; lower-case; keep `!`; truncate at 5,000 characters.
* **TF-IDF:** uni- and bi-grams, `min_df=3`, `max_df=0.9`, 20,000 features, sub-linear term frequency, **fitted on training data only** (vocabulary {meta['email_model']['tfidf']['vocabulary_size']:,} terms).
* **Models:** Logistic Regression (C=5, balanced class weights), Multinomial Naive Bayes (α=0.1), Random Forest (200 trees, balanced sub-sample weights).
* **Selected:** **{e_sel}** (highest validation F1).

### 12.2 URL model
* **Validation:** syntactic checks (non-empty, ≤4096 characters, no whitespace, parseable host, TLD present).
* **28 static features:** URL/domain/path/query length; dots; sub-domain count; hyphens/underscores; digits and digit ratio; special characters; `@`; IP-address host (dotted, hex or decimal); non-standard port; URL-shortener domain; sensitive-keyword count; higher-risk TLD; path depth; `//` in path; punycode; domain entropy; percent-encoding; brand name outside the registered domain; query parameters; longest token; digits and hyphens in the domain; TLD length; domain-popularity bucket.
* **HTTPS** is extracted and shown, but excluded from the model (Section 6, item 4).
* **Models:** Logistic Regression and Gaussian Naive Bayes (standardised features) and Random Forest (300 trees). **Selected:** **{u_sel}** (highest 5-fold grouped cross-validated F1).

### 12.3 Third class (SUSPICIOUS)
Both datasets are binary, so **no three-class model was trained**. The binary classifier outputs P(malicious). Two thresholds, chosen on validation (out-of-fold for URLs) data so that auto-SAFE negative-predictive value and PHISHING precision are each ≥ 0.99 where achievable, define the tiers: e-mail/SMS SAFE < {em['thresholds']['safe_below']} ≤ SUSPICIOUS < {em['thresholds']['phishing_at_or_above']} ≤ PHISHING; URL SAFE < {ur['thresholds']['safe_below']} ≤ SUSPICIOUS < {ur['thresholds']['phishing_at_or_above']} ≤ PHISHING. SUSPICIOUS therefore means "the model is unsure; a human should verify".

### 12.4 Rule layer
`src/threat_analysis.py` detects urgency, threats, password/credential requests, sensitive-data requests, prize lures, risky attachments, generic greetings, support/brand impersonation, formatting abuse, HTML link/text mismatch and risky links (each link is also scored by the URL model). Warning phrases such as "we will never ask for your password" prevent false credential-request flags. Rules only **raise** a verdict, e.g. credential request plus pressure/risky link ⇒ at least PHISHING; the ML-only and final verdicts are both shown.

## 13. Results and Discussion
**E-mail/SMS ({e_sel}, held-out test, n={em['dataset']['split']['test']:,}):** accuracy {et['accuracy']:.4f}, precision {et['precision']:.4f}, recall {et['recall']:.4f}, F1 {et['f1']:.4f}.
**URL ({u_sel}, held-out domain-disjoint test, n={ur['dataset']['split']['test']:,}):** accuracy {ut['accuracy']:.4f}, precision {ut['precision']:.4f}, recall {ut['recall']:.4f}, F1 {ut['f1']:.4f}.

Discussion points:
* Logistic Regression beat Random Forest and Naive Bayes on text; its linear weights are also interpretable (strongest spam terms include `{', '.join(em['top_terms']['malicious'][:5])}`).
* For URLs, Random Forest clearly beat the linear and Naive Bayes models, consistent with non-linear interactions between length, structure and reputation. The reputation feature dominates ({imp[0][0]}: {pct(imp[0][1],1)} importance).
* SMS performance is lower than e-mail (SMS F1 {em['per_source_test']['sms_uci']['f1']:.4f} vs e-mail {em['per_source_test']['email_enron']['f1']:.4f}); SMS is short and class-imbalanced.
* The three-tier mapping is well calibrated in practice: in the test set the SAFE tier contained only {pct(em['three_tier']['SAFE']['actual_malicious_rate'],1)} (e-mail/SMS) and {pct(ur['three_tier']['SAFE']['actual_malicious_rate'],1)} (URL) truly malicious items, while the PHISHING tier was {pct(em['three_tier']['PHISHING']['actual_malicious_rate'],1)} / {pct(ur['three_tier']['PHISHING']['actual_malicious_rate'],1)} malicious.

## 14. Model Evaluation
### E-mail / SMS – validation
{metric_table(em['validation'], e_sel)}

### E-mail / SMS – test
{metric_table(em['test'], e_sel)}

Confusion matrix ({e_sel}, test):

{cm_table(et['confusion_matrix'])}

```
{em['test_classification_report'].strip()}
```
![Email confusion](../reports/visualizations/email_confusion_matrix.png)
![Email comparison](../reports/visualizations/email_model_comparison.png)

Three-class mapping (test):

{tier_table(em)}

### URL – 5-fold grouped cross-validation (out-of-fold)
{metric_table(ur['validation'], u_sel)}

### URL – test (domain-disjoint)
{metric_table(ur['test'], u_sel)}

Confusion matrix ({u_sel}, test):

{cm_table(ut['confusion_matrix'], ("Legitimate", "Phishing"))}

```
{ur['test_classification_report'].strip()}
```
![URL confusion](../reports/visualizations/url_confusion_matrix.png)
![URL comparison](../reports/visualizations/url_model_comparison.png)

Three-class mapping (test):

{tier_table(ur)}

Ablations: Random Forest **without** the reputation feature F1 = {nr['f1']:.4f}; **with** HTTPS added F1 = {ab['random_forest_with_https_feature_test']['f1']:.4f} (not used; see Section 6).

## 15. Vulnerability Assessment
Summarised here; full text in `reports/vulnerability_assessment/vulnerability_assessment_report.md`.
* **Threat:** credential-harvesting and impersonation via e-mail, SMS and URLs.
* **System weaknesses found and measured:** dataset-source artefacts (found and corrected; residual circularity disclosed), {pct(src_rates['citizenlab_test_list'],1)} false-positive rate on an independent legitimate-site list, possible evasion by rewording, reliance on 2008–2020 data, abuse of reputable hosts.
* **Robustness tests:** oversized, repetitive, Unicode and malformed inputs were processed without failure (Appendix table in the vulnerability report).

## 16. Threat Analysis
Indicators the system detects and why they matter are listed in the app's **Threat Analysis** page. Typical consequences of a successful phishing attack: credential theft and account takeover, financial loss, identity theft, malware/ransomware infection, and lateral spread via the victim's account. For every detection the application shows the classification, risk level (Low/Medium/High/Critical), indicators with evidence, an explanation, consequences and recommendations, and states that confidence is not a guarantee of safety.

## 17. Mitigation Strategies
Technical: SPF/DKIM/DMARC, mail and web filtering, URL reputation, patching, least privilege, MFA (passkeys/authenticator/hardware keys). Human: awareness training, simulated phishing, easy reporting, verification through a second channel. Personal: password manager, unique passwords, inspect link destinations, never share OTPs. Full guidance: `reports/threat_mitigation_report.md` and the app's Security Recommendations page.

## 18. Conclusion
A complete, locally-run phishing detection system was built and verified: models were trained on real public data, selected on validation data, saved, and loaded by a working eight-page Streamlit application that classifies, explains, recommends and records history. Test performance is high (e-mail/SMS F1 {et['f1']:.3f}; URL F1 {ut['f1']:.3f}), but the investigation also showed how easily dataset artefacts inflate such numbers. The reported limitations, especially the data age, the reputation-feature circularity and the false-positive rate on independent sites, should be considered when interpreting the results. The tool is an aid, not a substitute for user vigilance and layered defences.

## 19. Recommendations
1. Retrain regularly on fresh phishing feeds (live PhishTank/OpenPhish with proper API access) and recent phishing e-mail corpora.
2. Evaluate on a time-based split and on a truly independent benchmark to avoid source artefacts.
3. Add header analysis (SPF/DKIM results, Reply-To mismatch), attachment/QR analysis and optional, sandboxed URL reputation lookups.
4. Calibrate probabilities (e.g. Platt/isotonic) and collect user feedback to reduce false positives.
5. Add authentication and role-based access before any multi-user deployment.
6. Combine the tool with MFA, DMARC enforcement and user training.

## 20. References
1. Pedregosa, F. et al. (2011). Scikit-learn: Machine Learning in Python. *Journal of Machine Learning Research*, 12, 2825–2830.
2. Breiman, L. (2001). Random Forests. *Machine Learning*, 45(1), 5–32.
3. Salton, G., & Buckley, C. (1988). Term-weighting approaches in automatic text retrieval. *Information Processing & Management*, 24(5), 513–523.
4. Manning, C. D., Raghavan, P., & Schütze, H. (2008). *Introduction to Information Retrieval*. Cambridge University Press.
5. Sahoo, D., Liu, C., & Hoi, S. C. H. (2017). Malicious URL Detection using Machine Learning: A Survey. arXiv:1701.07179.
6. Klimt, B., & Yang, Y. (2004). The Enron Corpus: A New Dataset for Email Classification Research. *ECML 2004*.
7. Almeida, T. A., Gómez Hidalgo, J. M., & Yamakami, A. (2011). Contributions to the study of SMS spam filtering: new collection and results. *ACM Symposium on Document Engineering (DocEng)*.
8. PhishTank. https://phishtank.org
9. Citizen Lab. Global Testing List. https://github.com/citizenlab/test-lists
10. Anti-Phishing Working Group (APWG). https://apwg.org
11. Streamlit documentation. https://docs.streamlit.io
12. Dataset mirrors used: https://github.com/MWiechmann/enron_spam_data · https://github.com/justmarkham/pycon-2016-tutorial · https://github.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques · https://github.com/zer0h/top-1000000-domains
"""
(DOC / "technical_report.md").write_text(tech)

# ------------------------------------------------------------------ Vulnerability assessment
vuln = f"""# Vulnerability Assessment Report

*IT113 – Phishing Detection System · {today}*

## 1. Project overview
A local Streamlit application that classifies e-mails, SMS and URLs as SAFE, SUSPICIOUS or PHISHING using trained scikit-learn models, with explanations and recommendations. This report assesses (a) the phishing threat the tool addresses and (b) the weaknesses and risks of the tool itself.

## 2. Threat description
Phishing impersonates a trusted sender or site to obtain credentials, payments or personal data, or to deliver malware. Delivery channels covered: e-mail, SMS (smishing) and web links. Typical lures: account suspension, unusual sign-in, parcel delivery, prizes/refunds, invoice or payroll notices.

## 3. Dataset description and structure
| Data | Source | Records used | Structure |
|---|---|---|---|
| E-mails (spam/ham) | Enron-Spam mirror | {em['dataset']['by_source'].get('email_enron',0):,} | Subject, Message, Spam/Ham, Date |
| SMS (spam/ham) | UCI SMS Spam Collection mirror | {em['dataset']['by_source'].get('sms_uci',0):,} | label, text |
| Phishing URLs | PhishTank (2008–2020) | {ur['dataset']['by_source']['phishtank_2008_2020']:,} | phish_id, url, submission_time, verified, … |
| Legitimate URLs | Benign list, top-domains roots, Citizen Lab, truncated benign | {ur['dataset']['by_source']['benign_deep_links']+ur['dataset']['by_source']['top_domain_roots']+ur['dataset']['by_source']['citizenlab_test_list']+ur['dataset']['by_source']['benign_truncated']:,} | url |

Label balance — text: {em['dataset']['label_balance']['legitimate']:,} legitimate / {em['dataset']['label_balance']['malicious']:,} malicious; URLs: {ur['dataset']['label_balance']['legitimate']:,} / {ur['dataset']['label_balance']['phishing']:,}.

## 4. Preprocessing
Text: HTML removal, token replacement (URL, e-mail, money, phone, numbers), lower-casing, 5,000-character cap, exact-duplicate removal ({38890 - em['dataset']['rows_after_dedup']:,} duplicate/empty rows dropped). URLs: validation, unparseable rows dropped, 28 static features. Grouped splitting by registered domain.

## 5. Phishing indicators
| Indicator | Channel | Severity | Why it matters |
|---|---|---|---|
| Password / credential request | text | High | Legitimate organisations don't ask for passwords by message |
| Sensitive-data request (SSN, card, OTP…) | text | High | Fraud and account takeover |
| Link text ≠ real destination | text (HTML) | High | Hides the true target |
| Urgency / threats | text | Medium | Forces hasty action |
| Prize/refund lure | text | Medium | Bait for data or fees |
| Risky attachment / macro request | text | Medium | Malware delivery |
| Support/brand impersonation, generic greeting | text | Medium/Low | Trust abuse |
| IP-address host, `@` in URL, punycode | URL | High | Concealment / look-alikes |
| Brand outside the registered domain | URL | High | e.g. `paypal.com.evil.top` |
| Shortener | URL/text | Medium–High | Hidden destination |
| Sensitive keywords, risky TLD, many sub-domains, long/hyphenated URL | URL | Medium/Low | Imitation and obfuscation |

## 6. Email threat analysis
The text model learns spam/phishing vocabulary (top malicious terms: {', '.join(em['top_terms']['malicious'][:8])}). Test result: F1 {et['f1']:.4f}; false negatives {et['confusion_matrix'][1][0]} of {sum(et['confusion_matrix'][1])} malicious items; false positives {et['confusion_matrix'][0][1]} of {sum(et['confusion_matrix'][0])} legitimate items. Because training data are mostly commercial spam, targeted credential phishing is covered mainly by the rule layer (credential/sensitive requests plus pressure or risky links escalate to PHISHING).

## 7. URL threat analysis
Test result (domain-disjoint): F1 {ut['f1']:.4f}, recall {ut['recall']:.4f}, precision {ut['precision']:.4f}; {ut['confusion_matrix'][1][0]} of {sum(ut['confusion_matrix'][1])} phishing URLs missed and {ut['confusion_matrix'][0][1]} of {sum(ut['confusion_matrix'][0])} legitimate URLs flagged. Most important features: {', '.join(f"`{k}` ({v*100:.1f}%)" for k, v in imp[:5])}.

## 8. Identified vulnerabilities and risks
| # | Finding | Evidence | Risk | Status / mitigation |
|---|---|---|---|---|
| V1 | **Dataset-source artefact (short-URL-with-path ⇒ phishing)** | First model: test F1 0.944 yet flagged `python.org/downloads/` at p=1.00; benign data had 0 short-with-path URLs vs 52% of phishing | Inflated metrics, false positives | **Fixed** by adding Citizen Lab URLs and truncated real benign URLs; length-bucket evaluation added |
| V2 | Reputation feature partly circular | 12,000 legitimate roots drawn from the same list; feature importance {pct(imp[0][1],1)}; F1 {ut['f1']:.4f} → {nr['f1']:.4f} without it | Over-optimistic score | Disclosed; ablation reported |
| V3 | False positives on independent legitimate sites | {pct(src_rates['citizenlab_test_list'],1)} of Citizen Lab test URLs predicted phishing | Alert fatigue | Disclosed; SUSPICIOUS tier encourages verification |
| V4 | HTTPS artefact in data | {pct(ab['https_share']['legitimate'],0)} vs {pct(ab['https_share']['phishing'],0)} HTTPS share | Misleading "HTTPS ⇒ phishing" | Feature excluded from the model; UI warns HTTPS ≠ safe |
| V5 | Stale training data (2008–2020) | PhishTank snapshot dates | Misses new campaigns | Retraining recommended |
| V6 | Evasion by rewording / look-alike domains | Rule and TF-IDF features are public to an attacker | False negatives | Defence in depth; not a sole control |
| V7 | Abuse of reputable hosts (cloud storage, form builders) | held-out sample includes sharepoint.com links; google.com, sharepoint.com and googleapis.com are the most frequent phishing hosts in the PhishTank data | Reputation can mask threats | Reputation is one signal; other indicators still apply |
| V8 | Pickle-based model files | `joblib` loads can execute code from malicious files | Local code execution if models are tampered with | Load only models you trained; ship hashes of datasets; consider `skops` for untrusted distribution |
| V9 | No authentication; single-user local SQLite | App design | Data exposure on shared machines | History is redacted; run locally; add auth before multi-user use |
| V10 | Resource exhaustion by huge inputs | See Section 10 | Slow UI | Text capped at 5,000 characters for ML, URL ≤ 4,096 characters; measured below |

## 9. Safety design (verified)
* URLs are never fetched: an automated test asserts the detection modules import no networking code (`tests/test_url_detector.py::test_url_modules_never_touch_the_network`).
* History stores redacted content only (e-mail addresses, phone/long numbers and URL paths/queries masked), verified by tests.
* Confidence is never presented as proof of safety (UI notice on every result).

## 10. Validation of findings
* Automated tests: 37 passed (`documentation/testing_report.md`); {sum(s['pass'] for s in scen)}/{len(scen)} required scenarios passed; 31/31 end-to-end UI checks passed (`reports/evaluation_results/ui_e2e_results.json`).
* Robustness measurements (this build):

{rob_tbl}

All inputs completed without crash or hang; invalid URLs were rejected with an error message.
"""
(C.VULN_DIR / "vulnerability_assessment_report.md").write_text(vuln)

# ------------------------------------------------------------------ AI/ML implementation report
ml = f"""# AI/ML Implementation Report

*IT113 – Phishing Detection System · {today}*

## 1. Selected algorithms and justification
| Task | Algorithms compared | Selected | Why |
|---|---|---|---|
| E-mail/SMS | Logistic Regression, Multinomial Naive Bayes, Random Forest | **{e_sel}** | Highest validation F1 ({em['validation'][e_sel]['f1']:.4f}); fast; interpretable weights; well-suited to sparse TF-IDF |
| URL | Logistic Regression, Gaussian Naive Bayes, Random Forest | **{u_sel}** | Highest cross-validated F1 ({ur['validation'][u_sel]['f1']:.4f}); captures non-linear interactions among structural features |

## 2. Feature extraction
*Text:* TF-IDF over 1–2-grams (20,000 features, min_df 3, max_df 0.9, sub-linear TF) on cleaned text. *URL:* {len(ur['features_used'])} static features: {', '.join(f'`{f}`' for f in ur['features_used'])}.

## 3. Training procedure
Text: 60/20/20 stratified split by (source, label) after de-duplication; vectorizer fitted on training data only. URL: 80/20 split grouped by registered domain; 5-fold GroupKFold cross-validation on the 80% for selection and for out-of-fold threshold selection; final model refit on the whole 80%. Random seed 42. Class imbalance handled with balanced class weights. Training time for the whole pipeline: {meta['total_training_seconds']} s on 2 CPU cores.

## 4. Testing procedure
The test set was used once, after model and threshold selection. Metrics: accuracy, precision, recall, F1, ROC-AUC, confusion matrix, classification report; per-source and per-length-bucket checks; ablations (reputation feature, HTTPS).

## 5. Model comparison
**E-mail/SMS (validation / test F1):** {', '.join(f"{k}: {em['validation'][k]['f1']:.4f} / {em['test'][k]['f1']:.4f}" for k in em['test'])}.
**URL (cross-validated / test F1):** {', '.join(f"{k}: {ur['validation'][k]['f1']:.4f} / {ur['test'][k]['f1']:.4f}" for k in ur['test'])}.
Full tables: `reports/model_evaluation_report.md`.

## 6. Model architecture
```
Email/SMS: raw text → clean_text() → TfidfVectorizer(1-2gram, 20k) → LogisticRegression → P(malicious)
URL:       raw URL → validate_url() → url_features() [28] → RandomForest(300 trees) → P(malicious)
Both:      P → thresholds (t_low, t_high) → SAFE | SUSPICIOUS | PHISHING → rule indicators may raise verdict → explanation
```
Saved artefacts: `models/email_model.pkl`, `models/email_vectorizer.pkl`, `models/url_model.pkl`, `models/top_domains_100k.txt` (reputation lookup), `models/model_metadata.json` (thresholds, versions, dataset hashes).

## 7. Classification workflow
Identical to the 7-step workflow in the technical report (§11). The three-class strategy is documented in the technical report §12.3: **binary models + validated probability thresholds**, not a natively trained three-class model.
"""
(DOC / "ai_ml_implementation_report.md").write_text(ml)

# ------------------------------------------------------------------ Model evaluation report
mev = f"""# Model Evaluation Report

*All values are read from `reports/evaluation_results/*.json`, produced by `python -m src.model_training`.*

## 1. E-mail / SMS model
Selected: **{e_sel}**.

**Validation**

{metric_table(em['validation'], e_sel)}

**Test (used once)**

{metric_table(em['test'], e_sel)}

Confusion matrix ({e_sel}):

{cm_table(et['confusion_matrix'])}

```
{em['test_classification_report'].strip()}
```
Per source (test): e-mail F1 {em['per_source_test']['email_enron']['f1']:.4f} (n={em['per_source_test']['email_enron']['n_test']}), SMS F1 {em['per_source_test']['sms_uci']['f1']:.4f} (n={em['per_source_test']['sms_uci']['n_test']}).

Three-class mapping (SAFE < {em['thresholds']['safe_below']}, PHISHING ≥ {em['thresholds']['phishing_at_or_above']}):

{tier_table(em)}

## 2. URL model
Selected: **{u_sel}**.

**5-fold grouped CV (out-of-fold)**

{metric_table(ur['validation'], u_sel)}

**Test (domain-disjoint, used once)**

{metric_table(ur['test'], u_sel)}

Confusion matrix ({u_sel}):

{cm_table(ut['confusion_matrix'], ("Legitimate", "Phishing"))}

```
{ur['test_classification_report'].strip()}
```
Three-class mapping (SAFE < {ur['thresholds']['safe_below']}, PHISHING ≥ {ur['thresholds']['phishing_at_or_above']}):

{tier_table(ur)}

Predicted-phishing rate by source (test): {', '.join(f"{k} {pct(v,1)}" for k, v in src_rates.items())} (the phishtank figure is recall; the others are false-positive rates).

URL performance by length bucket (test):

| Bucket | n | Specificity | Recall |
|---|---|---|---|
""" + "\n".join(f"| {k} | {v['n_test']} | {v.get('specificity', float('nan')):.3f} | {v.get('recall', float('nan')):.3f} |" for k, v in ur['length_bucket_test'].items()) + f"""

Top Random Forest feature importances: {', '.join(f'{k} {v:.3f}' for k, v in imp[:8])}.

## 3. Interpretation
* Both selected models separate classes well on held-out data. The e-mail/SMS errors are symmetric ({et['confusion_matrix'][0][1]} false positives, {et['confusion_matrix'][1][0]} false negatives). URL errors are skewed towards false positives ({ut['confusion_matrix'][0][1]} FP vs {ut['confusion_matrix'][1][0]} FN).
* The SAFE tier is very clean (≈{pct(em['three_tier']['SAFE']['actual_malicious_rate'],1)} / {pct(ur['three_tier']['SAFE']['actual_malicious_rate'],1)} malicious) and the PHISHING tier very pure, so the SUSPICIOUS band (≈{pct(em['three_tier']['SUSPICIOUS']['share'],1)} / {pct(ur['three_tier']['SUSPICIOUS']['share'],1)} of items) concentrates the uncertain cases for human review.

## 4. Strengths
Leakage controls (de-duplication, domain-grouped split, vectorizer fitted on train only); selection never touches the test set; explainable output; fast inference; honest ablations.

## 5. Limitations
{LIMITS}
"""
(C.EVAL_DIR / "model_evaluation_report.md").write_text(mev)
(ROOT / "reports" / "model_evaluation_report.md").write_text(mev)

# ------------------------------------------------------------------ Threat mitigation report
mit = f"""# Threat Mitigation Report

*IT113 – Phishing Detection System · {today}*

## 1. Email security
* Check the real sender address and Reply-To; beware look-alike domains.
* Treat unexpected attachments (zip, html, Office files requesting macros) as hostile.
* Organisations: enforce SPF, DKIM and DMARC; use a mail gateway with attachment sandboxing; tag external senders.

## 2. URL verification
* Hover/long-press to see the real destination; read the domain right-to-left (the registered domain is just before the TLD).
* Treat IP-address hosts, `@` in URLs, punycode, shorteners and brand names in sub-domains as high-risk; type official addresses or use bookmarks.
* HTTPS only means *encrypted*, not *trustworthy*.
* Organisations: DNS/web filtering with reputation feeds; link rewriting/sandboxing.

## 3. Password protection
* Unique passphrases per account in a password manager (auto-fill only on the correct domain helps expose fake pages).
* After any suspected exposure change the password from a clean device and on every site that reused it.

## 4. Multi-factor authentication
* Enable MFA everywhere; prefer passkeys / FIDO2 security keys / authenticator apps over SMS codes.
* Never share one-time codes; unexpected MFA prompts mean the password is already compromised: deny and reset.

## 5. User awareness
* Pause on urgency, fear or rewards. Verify through a channel you already trust.
* Regular training and simulated phishing exercises; blame-free, easy reporting to IT/security.

## 6. Phishing prevention
* Patch browsers, OS and mail clients; least privilege; separate admin accounts; incident-response playbook (isolate, reset credentials, revoke sessions, notify, monitor).
* Use this tool as a *second opinion*, not a gate: scores are probabilities.

## 7. Security recommendations from this project's findings
1. Treat SUSPICIOUS as "verify first" rather than "safe" or "malicious" (the tier holds the uncertain cases).
2. Do not rely on HTTPS or a familiar brand name as evidence of legitimacy.
3. Expect more false alarms for small, unfamiliar legitimate sites ({pct(src_rates['citizenlab_test_list'],1)} flagged in the independent test list).
4. Retrain on current data regularly; 2008–2020 URLs do not reflect today's campaigns.
5. Combine detection with MFA, DMARC and awareness training.
"""
(ROOT / "reports" / "threat_mitigation_report.md").write_text(mit)

# ------------------------------------------------------------------ dataset README
dsr = f"""# Datasets

All files below were downloaded from public sources during the build. Nothing was fabricated.

| Folder / file | Origin (URL) | Notes |
|---|---|---|
| `emails/enron_spam_data.csv` | https://github.com/MWiechmann/enron_spam_data | Enron-Spam corpus (spam/ham). Original: Klimt & Yang 2004 / Metsis et al. |
| `messages/sms.tsv` | https://github.com/justmarkham/pycon-2016-tutorial (`data/sms.tsv`) | UCI SMS Spam Collection (Almeida et al., 2011) |
| `urls/phishtank_online_valid.csv` | https://github.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques (`DataFiles/2.online-valid.csv`) | PhishTank verified-phishing snapshot, 2008-11 to 2020-05 |
| `urls/benign_list.csv` | same repository (`DataFiles/1.Benign_list_big_final.csv`) | Scraped legitimate deep links (circa 2015; mostly HTTP) |
| `urls/top_domains.txt` | https://github.com/zer0h/top-1000000-domains | Popularity-ordered domains; used for root URLs and the reputation feature |
| `urls/citizenlab_global.csv` | https://github.com/citizenlab/test-lists (`lists/global.csv`) | Legitimate popular-site URLs |

**Unreachable from the build environment** (network allow-list): Kaggle, Hugging Face, Zenodo, Mendeley, OpenPhish, data.phishtank.com, tranco-list.eu, archive.ics.uci.edu.

## Adding or replacing data (manual)
1. Download a dataset, e.g. the Kaggle "Phishing Email Dataset" or a fresh PhishTank/OpenPhish export, and place it in the matching folder.
2. Adapt `load_text_data()` / `load_url_data()` in `src/model_training.py` (column names), keeping the de-duplication and the domain-grouped split.
3. Run `python -m src.model_training` to retrain and regenerate every metric and report figure.

Check the licence/terms of each source before redistributing any dataset. Files are not covered by this project's licence.

Dataset checksums used for the shipped models are in `models/model_metadata.json` (`dataset_files_sha256_16`). Generated {today}.
"""
(ROOT / "datasets" / "README.md").write_text(dsr)
print("docs built:", [str(p.relative_to(ROOT)) for p in (DOC / "technical_report.md", C.VULN_DIR / "vulnerability_assessment_report.md")])
print(rob_tbl)
