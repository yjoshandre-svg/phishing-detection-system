# Model Evaluation Report

*All values are read from `reports/evaluation_results/*.json`, produced by `python -m src.model_training`.*

## 1. E-mail / SMS model
Selected: **Logistic Regression**.

**Validation**

| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression ⭐ | 0.9796 | 0.9804 | 0.9732 | 0.9768 | 0.9972 |
| Multinomial Naive Bayes | 0.9575 | 0.9367 | 0.9688 | 0.9525 | 0.9945 |
| Random Forest | 0.9688 | 0.9802 | 0.9483 | 0.9640 | 0.9952 |

**Test (used once)**

| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression ⭐ | 0.9768 | 0.9741 | 0.9732 | 0.9736 | 0.9965 |
| Multinomial Naive Bayes | 0.9579 | 0.9354 | 0.9715 | 0.9531 | 0.9948 |
| Random Forest | 0.9715 | 0.9837 | 0.9510 | 0.9671 | 0.9953 |

Confusion matrix (Logistic Regression):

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
Per source (test): e-mail F1 0.9805 (n=5755), SMS F1 0.8258 (n=1018).

Three-class mapping (SAFE < 0.35, PHISHING ≥ 0.65):

| Tier | Test items | Share | Actually malicious |
|---|---|---|---|
| SAFE | 3711 | 54.8% | 1.4% |
| SUSPICIOUS | 177 | 2.6% | 48.6% |
| PHISHING | 2885 | 42.6% | 98.5% |

## 2. URL model
Selected: **Random Forest**.

**5-fold grouped CV (out-of-fold)**

| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression | 0.9164 | 0.7458 | 0.9252 | 0.8259 | 0.9679 |
| Gaussian Naive Bayes | 0.8688 | 0.8815 | 0.4479 | 0.5939 | 0.9490 |
| Random Forest ⭐ | 0.9621 | 0.8677 | 0.9709 | 0.9165 | 0.9956 |

**Test (domain-disjoint, used once)**

| Model | Accuracy | Precision | Recall | F1-score | ROC-AUC |
|---|---|---|---|---|---|
| Logistic Regression | 0.9658 | 0.8873 | 0.9822 | 0.9323 | 0.9918 |
| Gaussian Naive Bayes | 0.8563 | 0.9193 | 0.4393 | 0.5945 | 0.9512 |
| Random Forest ⭐ | 0.9845 | 0.9501 | 0.9870 | 0.9682 | 0.9985 |

Confusion matrix (Random Forest):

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
Three-class mapping (SAFE < 0.53, PHISHING ≥ 0.86):

| Tier | Test items | Share | Actually malicious |
|---|---|---|---|
| SAFE | 9704 | 75.4% | 0.4% |
| SUSPICIOUS | 331 | 2.6% | 67.4% |
| PHISHING | 2842 | 22.1% | 99.3% |

Predicted-phishing rate by source (test): benign_deep_links 0.8%, top_domain_roots 0.5%, citizenlab_test_list 27.8%, benign_truncated 0.4%, phishtank_2008_2020 98.7% (the phishtank figure is recall; the others are false-positive rates).

URL performance by length bucket (test):

| Bucket | n | Specificity | Recall |
|---|---|---|---|
| 0-40 | 4313 | 0.972 | 0.962 |
| 40-80 | 2028 | 0.985 | 1.000 |
| 80-120 | 4972 | 0.989 | 1.000 |
| 120-inf | 1564 | 1.000 | 0.999 |

Top Random Forest feature importances: domain_rank_bucket 0.385, domain_length 0.089, url_length 0.079, path_length 0.077, n_hyphens 0.062, domain_entropy 0.054, n_subdomains 0.042, path_depth 0.033.

## 3. Interpretation
* Both selected models separate classes well on held-out data. The e-mail/SMS errors are symmetric (77 false positives, 80 false negatives). URL errors are skewed towards false positives (160 FP vs 40 FN).
* The SAFE tier is very clean (≈1.4% / 0.4% malicious) and the PHISHING tier very pure, so the SUSPICIOUS band (≈2.6% / 2.6% of items) concentrates the uncertain cases for human review.

## 4. Strengths
Leakage controls (de-duplication, domain-grouped split, vectorizer fitted on train only); selection never touches the test set; explainable output; fast inference; honest ablations.

## 5. Limitations

1. **Data age and style.** The phishing URLs are PhishTank records from 2008–2020. The e-mail model is trained on Enron-corpus spam and the UCI SMS Spam Collection, which are mostly commercial spam, not modern targeted credential phishing. Performance on current campaigns (QR-code phishing, AI-written lures, fresh look-alike domains) is **not measured** here.
2. **Reputation feature is partly circular.** 12,000 of the legitimate URLs are root URLs drawn from the same public top-domains list that supplies the `domain_rank_bucket` feature (the feature carries 38.5% of Random Forest importance). Without it, F1 falls from 0.9682 to 0.8784. The lexical-only figure is the more conservative estimate of how well URL text alone separates phishing from legitimate pages.
3. **False positives on independent legitimate sites.** On the test portion of the Citizen Lab list (a source independent of the reputation list), 27.8% of legitimate URLs were predicted as phishing, versus 0.8% on the large benign scrape. Obscure but legitimate sites are at higher risk of being flagged.
4. **HTTPS deliberately excluded.** In the data, 18% of legitimate and 46% of phishing URLs use HTTPS, a collection-era artefact. Including it would raise test F1 to 0.9729 but teach the false rule "HTTPS ⇒ phishing".
5. **Binary datasets.** SUSPICIOUS is derived from probability thresholds chosen on validation data (not a natively trained third class).
6. **Static analysis only.** Page content, redirects, certificates, WHOIS age and live blocklists are not consulted, by design (safety requirement).
7. **Compromised or abused popular hosts** (cloud storage, form builders, URL shorteners) can host phishing under a reputable domain; URL text alone cannot always expose this.
8. **Evasion.** An attacker who knows the features and wording can craft content to score low.

