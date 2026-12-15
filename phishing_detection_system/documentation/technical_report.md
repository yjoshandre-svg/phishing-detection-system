# AI- and Machine Learning-Based Phishing Detection System

**Technical Project Report**

| | |
|---|---|
| Course | IT113 – Information Assurance and Security 2 |
| Institution | Caraga State University |
| Project focus | Threat Detection – Phishing Detection |
| Prepared by | [Student name(s)] |
| Section / Instructor | [Section] / [Instructor] |
| Date | 2026-12-15 |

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

1. **Data age and style.** The phishing URLs are PhishTank records from 2008–2020. The e-mail model is trained on Enron-corpus spam and the UCI SMS Spam Collection, which are mostly commercial spam, not modern targeted credential phishing. Performance on current campaigns (QR-code phishing, AI-written lures, fresh look-alike domains) is **not measured** here.
2. **Reputation feature is partly circular.** 12,000 of the legitimate URLs are root URLs drawn from the same public top-domains list that supplies the `domain_rank_bucket` feature (the feature carries 38.5% of Random Forest importance). Without it, F1 falls from 0.9682 to 0.8784. The lexical-only figure is the more conservative estimate of how well URL text alone separates phishing from legitimate pages.
3. **False positives on independent legitimate sites.** On the test portion of the Citizen Lab list (a source independent of the reputation list), 27.8% of legitimate URLs were predicted as phishing, versus 0.8% on the large benign scrape. Obscure but legitimate sites are at higher risk of being flagged.
4. **HTTPS deliberately excluded.** In the data, 18% of legitimate and 46% of phishing URLs use HTTPS, a collection-era artefact. Including it would raise test F1 to 0.9729 but teach the false rule "HTTPS ⇒ phishing".
5. **Binary datasets.** SUSPICIOUS is derived from probability thresholds chosen on validation data (not a natively trained third class).
6. **Static analysis only.** Page content, redirects, certificates, WHOIS age and live blocklists are not consulted, by design (safety requirement).
7. **Compromised or abused popular hosts** (cloud storage, form builders, URL shorteners) can host phishing under a reputable domain; URL text alone cannot always expose this.
8. **Evasion.** An attacker who knows the features and wording can craft content to score low.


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
8. **Verification:** 10 scenario tests, 37 automated tests, and end-to-end browser tests of the running application (`documentation/testing_report.md`).

**A development finding worth reporting.** The first URL model reached test F1 = 0.944, but a spot-check showed it flagged `python.org/downloads/` as 100% phishing. Diagnosis: the legitimate-URL sources contained **no** URL that was both short and had a path, whereas 52% of PhishTank URLs were exactly that, so the model had learned "short URL with a path ⇒ phishing". The headline score was inflated by the same artefact. The data were corrected by adding the Citizen Lab list and path-truncated prefixes of real benign URLs; the honest lexical-only F1 then dropped to 0.8784; a domain-reputation feature (public top-domains list) was added, reaching 0.9682 with the caveats in Section 6.

## 9. Dataset Description
| Dataset | Source | Use | Rows used |
|---|---|---|---|
| Enron-Spam e-mails (spam/ham) | `github.com/MWiechmann/enron_spam_data` (derived from the Enron corpus) | E-mail model | 28,772 (after de-duplication) |
| SMS Spam Collection (ham/spam) | UCI ML Repository, via `github.com/justmarkham/pycon-2016-tutorial` | SMS model | 5,091 (after de-duplication) |
| PhishTank verified phishing URLs (2008–2020) | `phishtank.org`, via `github.com/shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques` | URL model (malicious) | 14,825 |
| Benign URL list (deep links) | same repository (`1.Benign_list_big_final.csv`) | URL model (legitimate) | 35,378 |
| Top-domains list | `github.com/zer0h/top-1000000-domains` | 12,000 sampled root URLs (ranks 1–100,000) + reputation feature | 12,000 |
| Citizen Lab global test list | `github.com/citizenlab/test-lists` | Legitimate popular-site URLs | 1,720 |
| Path-truncated benign URLs | Derived from real benign URLs (host + first 1–2 path segments) | Coverage fix (Section 8) | 3,750 |

**Not obtained:** Kaggle, Hugging Face, Zenodo, Mendeley, OpenPhish and the live PhishTank feed were unreachable from the build environment (network allow-list). No data were fabricated; the system uses only the files above. `datasets/README.md` explains how to add other datasets.

**Structure.** E-mail: `Subject`, `Message`, `Spam/Ham`, `Date`. SMS: tab-separated `label`, `text`. URLs: one URL per line (benign) or PhishTank CSV columns (`phish_id`, `url`, `submission_time`, `verified`, …). Combined e-mail+SMS set: 33,863 messages (18,965 legitimate / 14,898 spam-phishing). URL set: 67,673 URLs (52,848 legitimate / 14,825 phishing; 19,594 registered domains).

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
* **TF-IDF:** uni- and bi-grams, `min_df=3`, `max_df=0.9`, 20,000 features, sub-linear term frequency, **fitted on training data only** (vocabulary 20,000 terms).
* **Models:** Logistic Regression (C=5, balanced class weights), Multinomial Naive Bayes (α=0.1), Random Forest (200 trees, balanced sub-sample weights).
* **Selected:** **Logistic Regression** (highest validation F1).

### 12.2 URL model
* **Validation:** syntactic checks (non-empty, ≤4096 characters, no whitespace, parseable host, TLD present).
* **28 static features:** URL/domain/path/query length; dots; sub-domain count; hyphens/underscores; digits and digit ratio; special characters; `@`; IP-address host (dotted, hex or decimal); non-standard port; URL-shortener domain; sensitive-keyword count; higher-risk TLD; path depth; `//` in path; punycode; domain entropy; percent-encoding; brand name outside the registered domain; query parameters; longest token; digits and hyphens in the domain; TLD length; domain-popularity bucket.
* **HTTPS** is extracted and shown, but excluded from the model (Section 6, item 4).
* **Models:** Logistic Regression and Gaussian Naive Bayes (standardised features) and Random Forest (300 trees). **Selected:** **Random Forest** (highest 5-fold grouped cross-validated F1).

### 12.3 Third class (SUSPICIOUS)
Both datasets are binary, so **no three-class model was trained**. The binary classifier outputs P(malicious). Two thresholds, chosen on validation (out-of-fold for URLs) data so that auto-SAFE negative-predictive value and PHISHING precision are each ≥ 0.99 where achievable, define the tiers: e-mail/SMS SAFE < 0.35 ≤ SUSPICIOUS < 0.65 ≤ PHISHING; URL SAFE < 0.53 ≤ SUSPICIOUS < 0.86 ≤ PHISHING. SUSPICIOUS therefore means "the model is unsure; a human should verify".

### 12.4 Rule layer
`src/threat_analysis.py` detects urgency, threats, password/credential requests, sensitive-data requests, prize lures, risky attachments, generic greetings, support/brand impersonation, formatting abuse, HTML link/text mismatch and risky links (each link is also scored by the URL model). Warning phrases such as "we will never ask for your password" prevent false credential-request flags. Rules only **raise** a verdict, e.g. credential request plus pressure/risky link ⇒ at least PHISHING; the ML-only and final verdicts are both shown.

## 13. Results and Discussion
**E-mail/SMS (Logistic Regression, held-out test, n=6,773):** accuracy 0.9768, precision 0.9741, recall 0.9732, F1 0.9736.
**URL (Random Forest, held-out domain-disjoint test, n=12,877):** accuracy 0.9845, precision 0.9501, recall 0.9870, F1 0.9682.

Discussion points:
* Logistic Regression beat Random Forest and Naive Bayes on text; its linear weights are also interpretable (strongest spam terms include `http, software, numtoken, your, re`).
* For URLs, Random Forest clearly beat the linear and Naive Bayes models, consistent with non-linear interactions between length, structure and reputation. The reputation feature dominates (domain_rank_bucket: 38.5% importance).
* SMS performance is lower than e-mail (SMS F1 0.8258 vs e-mail 0.9805); SMS is short and class-imbalanced.
* The three-tier mapping is well calibrated in practice: in the test set the SAFE tier contained only 1.4% (e-mail/SMS) and 0.4% (URL) truly malicious items, while the PHISHING tier was 98.5% / 99.3% malicious.

## 14. Model Evaluation
### E-mail / SMS – validation
| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression ⭐ | 0.9796 | 0.9804 | 0.9732 | 0.9768 | 0.9972 |
| Multinomial Naive Bayes | 0.9575 | 0.9367 | 0.9688 | 0.9525 | 0.9945 |
| Random Forest | 0.9688 | 0.9802 | 0.9483 | 0.9640 | 0.9952 |

### E-mail / SMS – test
| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression ⭐ | 0.9768 | 0.9741 | 0.9732 | 0.9736 | 0.9965 |
| Multinomial Naive Bayes | 0.9579 | 0.9354 | 0.9715 | 0.9531 | 0.9948 |
| Random Forest | 0.9715 | 0.9837 | 0.9510 | 0.9671 | 0.9953 |

Confusion matrix (Logistic Regression, test):

| | Pred. Legitimate | Pred. Malicious |
|---|---|---|
| **Actual Legitimate** | 3716 | 77 |
| **Actual Malicious** | 80 | 2900 |

```
precision    recall  f1-score   support

   legitimate     0.9789    0.9797    0.9793      3793
spam/phishing     0.9741    0.9732    0.9736      2980

     accuracy                         0.9768      6773
    macro avg     0.9765    0.9764    0.9765      6773
 weighted avg     0.9768    0.9768    0.9768      6773
```
![Email confusion](../reports/visualizations/email_confusion_matrix.png)
![Email comparison](../reports/visualizations/email_model_comparison.png)

Three-class mapping (test):

| Tier | Test items | Share | Actually malicious |
|---|---|---|---|
| SAFE | 3711 | 54.8% | 1.4% |
| SUSPICIOUS | 177 | 2.6% | 48.6% |
| PHISHING | 2885 | 42.6% | 98.5% |

### URL – 5-fold grouped cross-validation (out-of-fold)
| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression | 0.9164 | 0.7458 | 0.9252 | 0.8259 | 0.9679 |
| Gaussian Naive Bayes | 0.8688 | 0.8815 | 0.4479 | 0.5939 | 0.9490 |
| Random Forest ⭐ | 0.9621 | 0.8677 | 0.9709 | 0.9165 | 0.9956 |

### URL – test (domain-disjoint)
| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression | 0.9658 | 0.8873 | 0.9822 | 0.9323 | 0.9918 |
| Gaussian Naive Bayes | 0.8563 | 0.9193 | 0.4393 | 0.5945 | 0.9512 |
| Random Forest ⭐ | 0.9845 | 0.9501 | 0.9870 | 0.9682 | 0.9985 |

Confusion matrix (Random Forest, test):

| | Pred. Legitimate | Pred. Phishing |
|---|---|---|
| **Actual Legitimate** | 9630 | 160 |
| **Actual Phishing** | 40 | 3047 |

```
precision    recall  f1-score   support

  legitimate     0.9959    0.9837    0.9897      9790
    phishing     0.9501    0.9870    0.9682      3087

    accuracy                         0.9845     12877
   macro avg     0.9730    0.9853    0.9790     12877
weighted avg     0.9849    0.9845    0.9846     12877
```
![URL confusion](../reports/visualizations/url_confusion_matrix.png)
![URL comparison](../reports/visualizations/url_model_comparison.png)

Three-class mapping (test):

| Tier | Test items | Share | Actually malicious |
|---|---|---|---|
| SAFE | 9704 | 75.4% | 0.4% |
| SUSPICIOUS | 331 | 2.6% | 67.4% |
| PHISHING | 2842 | 22.1% | 99.3% |

Ablations: Random Forest **without** the reputation feature F1 = 0.8784; **with** HTTPS added F1 = 0.9729 (not used; see Section 6).

## 15. Vulnerability Assessment
Summarised here; full text in `reports/vulnerability_assessment/vulnerability_assessment_report.md`.
* **Threat:** credential-harvesting and impersonation via e-mail, SMS and URLs.
* **System weaknesses found and measured:** dataset-source artefacts (found and corrected; residual circularity disclosed), 27.8% false-positive rate on an independent legitimate-site list, possible evasion by rewording, reliance on 2008–2020 data, abuse of reputable hosts.
* **Robustness tests:** oversized, repetitive, Unicode and malformed inputs were processed without failure (Appendix table in the vulnerability report).

## 16. Threat Analysis
Indicators the system detects and why they matter are listed in the app's **Threat Analysis** page. Typical consequences of a successful phishing attack: credential theft and account takeover, financial loss, identity theft, malware/ransomware infection, and lateral spread via the victim's account. For every detection the application shows the classification, risk level (Low/Medium/High/Critical), indicators with evidence, an explanation, consequences and recommendations, and states that confidence is not a guarantee of safety.

## 17. Mitigation Strategies
Technical: SPF/DKIM/DMARC, mail and web filtering, URL reputation, patching, least privilege, MFA (passkeys/authenticator/hardware keys). Human: awareness training, simulated phishing, easy reporting, verification through a second channel. Personal: password manager, unique passwords, inspect link destinations, never share OTPs. Full guidance: `reports/threat_mitigation_report.md` and the app's Security Recommendations page.

## 18. Conclusion
A complete, locally-run phishing detection system was built and verified: models were trained on real public data, selected on validation data, saved, and loaded by a working eight-page Streamlit application that classifies, explains, recommends and records history. Test performance is high (e-mail/SMS F1 0.974; URL F1 0.968), but the investigation also showed how easily dataset artefacts inflate such numbers. The reported limitations, especially the data age, the reputation-feature circularity and the false-positive rate on independent sites, should be considered when interpreting the results. The tool is an aid, not a substitute for user vigilance and layered defences.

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
