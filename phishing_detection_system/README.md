# PhishGuard AI – AI- and Machine Learning-Based Phishing Detection System

IT113 – Information Assurance and Security 2 · Caraga State University

Detects phishing in **e-mails, SMS and URLs**, classifies them **SAFE / SUSPICIOUS / PHISHING**, explains why, and recommends actions.
Runs locally. URLs are analysed as text only and are **never opened**.

## Quick start
```bash
pip install -r requirements.txt
streamlit run app.py
```
Open http://localhost:8501. Trained models are already in `models/`; the app loads them and never retrains.

To retrain from the datasets in `datasets/` (about 90 s):
```bash
python -m src.model_training
```

## Pages
Dashboard · Email/Message Detection · URL Detection · Detection History · Model Evaluation · Threat Analysis · Security Recommendations · About

## Tests
```bash
python -m pytest tests -q            # 37 automated tests
python tests/run_scenarios.py        # the 10 required scenarios -> documentation/testing_report.md
python documentation/build_docs.py   # regenerate reports from real results
```

## Results (held-out test sets; see reports for caveats)
| Task | Model | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|---|
| E-mail/SMS | Logistic Regression + TF-IDF | 0.9768 | 0.9741 | 0.9732 | 0.9736 |
| URL | Random Forest (28 static features) | 0.9845 | 0.9501 | 0.9870 | 0.9682 |

Important caveats: the URL score depends heavily on a domain-popularity feature (lexical-only F1 = 0.878), the phishing URLs are from 2008–2020, and about 28% of an independent legitimate-site list was flagged. SUSPICIOUS is derived from probability thresholds because the datasets are binary. Details: `reports/model_evaluation_report.md` and `documentation/technical_report.md`.

## Structure
```
app.py · requirements.txt · README.md
src/        preprocessing, feature_extraction, email_detector, url_detector, threat_analysis,
            model_training, evaluation, history, ui, config
pages/      dashboard, email_detection, url_detection, history, model_evaluation,
            threat_analysis, recommendations, about
models/     email_model.pkl, email_vectorizer.pkl, url_model.pkl, top_domains_100k.txt, model_metadata.json
datasets/   emails/, messages/, urls/  (+ README.md with sources)
reports/    evaluation_results/, visualizations/, vulnerability_assessment/, threat_mitigation_report.md
tests/      unit tests, scenario runner, held-out PhishTank sample
documentation/  technical_report (.md/.pdf), presentation (.md/.pptx), testing_report, AI/ML report
screenshots/
```

Educational tool: it can be wrong in both directions and must not be your only defence. Load only model files you trained yourself (they are pickles).
