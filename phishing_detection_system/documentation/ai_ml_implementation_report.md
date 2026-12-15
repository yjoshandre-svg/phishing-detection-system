# AI/ML Implementation Report

*IT113 – Phishing Detection System · 2026-12-15*

## 1. Selected algorithms and justification
| Task | Algorithms compared | Selected | Why |
|---|---|---|---|
| E-mail/SMS | Logistic Regression, Multinomial Naive Bayes, Random Forest | **Logistic Regression** | Highest validation F1 (0.9768); fast; interpretable weights; well-suited to sparse TF-IDF |
| URL | Logistic Regression, Gaussian Naive Bayes, Random Forest | **Random Forest** | Highest cross-validated F1 (0.9165); captures non-linear interactions among structural features |

## 2. Feature extraction
*Text:* TF-IDF over 1–2-grams (20,000 features, min_df 3, max_df 0.9, sub-linear TF) on cleaned text. *URL:* 29 static features: `url_length`, `domain_length`, `path_length`, `query_length`, `n_dots`, `n_subdomains`, `n_hyphens`, `n_underscores`, `n_digits`, `digit_ratio`, `n_special_chars`, `has_at`, `has_ip`, `has_port`, `is_shortener`, `n_suspicious_keywords`, `risky_tld`, `path_depth`, `has_double_slash_path`, `has_punycode`, `domain_entropy`, `n_encoded_chars`, `brand_in_subdomain_or_path`, `n_params`, `longest_token`, `domain_digit_count`, `domain_hyphens`, `tld_length`, `domain_rank_bucket`.

## 3. Training procedure
Text: 60/20/20 stratified split by (source, label) after de-duplication; vectorizer fitted on training data only. URL: 80/20 split grouped by registered domain; 5-fold GroupKFold cross-validation on the 80% for selection and for out-of-fold threshold selection; final model refit on the whole 80%. Random seed 42. Class imbalance handled with balanced class weights. Training time for the whole pipeline: 80.4 s on 2 CPU cores.

## 4. Testing procedure
The test set was used once, after model and threshold selection. Metrics: accuracy, precision, recall, F1, ROC-AUC, confusion matrix, classification report; per-source and per-length-bucket checks; ablations (reputation feature, HTTPS).

## 5. Model comparison
**E-mail/SMS (validation / test F1):** Logistic Regression: 0.9768 / 0.9736, Multinomial Naive Bayes: 0.9525 / 0.9531, Random Forest: 0.9640 / 0.9671.
**URL (cross-validated / test F1):** Logistic Regression: 0.8259 / 0.9323, Gaussian Naive Bayes: 0.5939 / 0.5945, Random Forest: 0.9165 / 0.9682.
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
