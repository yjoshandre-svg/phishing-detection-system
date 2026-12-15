# Final Presentation – AI- and Machine Learning-Based Phishing Detection System

## Slide 1: AI- and Machine Learning-Based Phishing Detection System

- IT113 – Information Assurance and Security 2
- Caraga State University
- Threat Detection: Phishing Detection
- [Student name(s)] · [Section] · [Instructor]

**Speaker notes:** Introduce the project: a working application that classifies emails, SMS and URLs as SAFE, SUSPICIOUS or PHISHING using machine learning, then explains and recommends.

## Slide 2: Introduction

- Phishing = impersonation to steal credentials, money or data
- Channels: e-mail, SMS, malicious links
- Our tool: local, explainable, ML-based detection
- URLs are analysed statically, never opened

**Speaker notes:** Explain why phishing matters and that our tool analyses text and URL structure only. Stress the safety rule: no URL is ever visited.

## Slide 3: Problem Statement

- Users cannot reliably judge messages and links
- Blocklists lag behind new phishing domains
- Need: quick, explainable, privacy-preserving second opinion

**Speaker notes:** State the problem: volume and sophistication of phishing vs. human judgement; we want a transparent tool, not a black box.

## Slide 4: Objectives

- 1. Analyse datasets of legitimate and phishing e-mails, messages and URLs
- 2. Build ML models to detect and classify phishing
- 3. Evaluate performance and give security recommendations

**Speaker notes:** Read the three official objectives and note that each maps to a part of the system: data, models, evaluation page and recommendations.

## Slide 5: Scope and Limitations

- In scope: e-mail/SMS text, URLs, 3-tier verdicts, explanations, history
- Out of scope: attachments, page content, live blocklists, authentication
- Data: PhishTank 2008-2020; Enron & SMS spam (not modern targeted phishing)
- Binary datasets → SUSPICIOUS via validated thresholds

**Speaker notes:** Be upfront about limits: data age, spam-vs-phishing mismatch, and that the third class is a threshold mapping, not a trained 3-class model.

## Slide 6: System Architecture

- Streamlit UI → detectors → features → models
- Rule layer explains and can only raise verdicts
- SQLite history with redacted content
- Offline training pipeline; app loads saved models

*Visual: `reports/visualizations/architecture_diagram.png`*

**Speaker notes:** Walk through the layers top to bottom. Emphasise that the app loads saved joblib models and never retrains at start-up.

## Slide 7: Dataset and Methodology

- E-mail/SMS: 33,863 de-duplicated messages (Enron-Spam, UCI SMS)
- URLs: 67,673 (PhishTank + benign lists + Citizen Lab + top-domains)
- Split: 60/20/20 text; URL 80/20 grouped by domain + 5-fold CV
- Selection on validation only; test set used once

**Speaker notes:** Describe the public sources and the leakage controls: duplicates removed, domain-grouped split, vectorizer fitted on training data only. Mention that Kaggle/HF were unreachable, so no data were invented.

## Slide 8: Machine Learning Algorithms

- TF-IDF (1–2-grams) + Logistic Regression / Naive Bayes / Random Forest
- 28 static URL features + LR / Gaussian NB / Random Forest
- Selected: Logistic Regression (text), Random Forest (URL)
- Three tiers from probability thresholds chosen on validation data

**Speaker notes:** Explain why each algorithm was compared and which won on validation F1. Clarify: models are binary; SUSPICIOUS is the uncertain band between two thresholds.

## Slide 9: System Features

- Dashboard with live statistics and charts
- Email/Message and URL detection with explanations
- History with redaction and clear
- Model evaluation, threat analysis, recommendations, about

*Visual: `screenshots/05_dashboard.png`*

**Speaker notes:** Show the eight pages. Every statistic on the dashboard comes from the history database; nothing is hard-coded.

## Slide 10: System Workflow

- Input → Preprocess → ML analysis → Classify → Explain → Recommend → Save history

*Visual: `reports/visualizations/workflow_diagram.png`*

**Speaker notes:** Walk through the seven workflow steps, which the application implements exactly in this order.

## Slide 11: Live Demonstration

- 1. Paste the credential-phishing e-mail → PHISHING, indicators, advice
- 2. Paste a normal SMS → SAFE
- 3. URL with brand in sub-domain → PHISHING
- 4. Dashboard and history update; clear history

*Visual: `screenshots/02_email_detection_phishing.png`*

**Speaker notes:** Run the demo live: command is 'streamlit run app.py'. Use the built-in samples. Point out the ML-vs-final verdict line and the note that confidence is not a guarantee.

## Slide 12: Model Evaluation

- E-mail/SMS (Logistic Regression) test: acc 0.977 · prec 0.974 · rec 0.973 · F1 0.974
- URL (Random Forest) test: acc 0.984 · prec 0.950 · rec 0.987 · F1 0.968
- URL lexical-only (no reputation feature): F1 0.878
- False positives on independent legit list: 28%

*Visual: `reports/visualizations/url_confusion_matrix.png`*

**Speaker notes:** Present real numbers and the honesty points: the reputation feature is partly circular, so the lexical-only F1 is the conservative estimate; independent legitimate sites are flagged more often.

## Slide 13: Threat Analysis

- Indicators: urgency, threats, credential/sensitive requests, lures, impersonation, risky links
- URL: IP host, '@', shortener, brand in sub-domain, keywords, punycode
- Consequences: account takeover, financial loss, identity theft, malware

*Visual: `screenshots/10_threat_analysis.png`*

**Speaker notes:** Explain that each verdict includes evidence snippets, consequences and a risk level. Mention the development finding: our first URL model learned a data artefact, which we diagnosed and corrected.

## Slide 14: Security Recommendations

- Verify via a second channel; never click unexpected links
- Password manager + unique passwords
- MFA (passkeys / authenticator / hardware keys)
- Report suspicious messages; keep software patched
- Treat SUSPICIOUS as 'verify first'

**Speaker notes:** Give practical advice; relate it to results: HTTPS and familiar brand names are not proof of legitimacy.

## Slide 15: Conclusion

- Working, tested, explainable phishing detector
- 37 automated tests, 10/10 scenarios, 31/31 UI checks
- Honest limits: data age, reputation circularity, false positives
- Next: fresh data, calibration, header/attachment analysis

**Speaker notes:** Summarise achievements and limits. Thank the audience and invite questions.
