import streamlit as st

from src import ui

ui.header("About the Project", "AI- and Machine Learning-Based Phishing Detection System · IT113 Information Assurance and Security 2 · Caraga State University")
meta, em, ur = ui.load_results()

st.markdown("""
**Focus:** Threat detection – phishing detection for emails, text messages and URLs, classified as **SAFE**, **SUSPICIOUS** or **PHISHING**, with explanations and security recommendations.

**Objectives**
1. Analyse cybersecurity datasets with legitimate and phishing-related emails, messages and URLs.
2. Develop ML models that detect and classify phishing threats.
3. Evaluate performance and provide security recommendations from the findings.
""")

st.subheader("System workflow")
st.graphviz_chart("""
digraph G { rankdir=LR; bgcolor="transparent"; node [shape=box, style="rounded,filled", fillcolor="#111a2e", color="#3b82f6", fontcolor="#e5e7eb", fontname="Helvetica"]; edge [color="#94a3b8"];
 A [label="1. User input\\n(Email/Message or URL)"]; B [label="2. Preprocessing\\n(clean text / extract URL features)"];
 C [label="3. ML analysis\\n(TF-IDF + model / URL model)"]; D [label="4. Classification\\nSAFE · SUSPICIOUS · PHISHING"];
 E [label="5. Explanation\\n(indicators + reasons)"]; F [label="6. Recommendations"]; G [label="7. Save history\\n→ dashboard"];
 A->B->C->D->E->F->G; }
""")

st.subheader("Architecture")
st.markdown("""
| Layer | Components |
|---|---|
| Interface | Streamlit multi-page app (`app.py`, `pages/`) |
| Detection | `src/email_detector.py`, `src/url_detector.py` (load saved models, never retrain) |
| Features | `src/preprocessing.py` (text cleaning), `src/feature_extraction.py` (static URL features) |
| Analysis | `src/threat_analysis.py` (indicators, explanations, escalation rules, recommendations) |
| Training | `src/model_training.py`, `src/evaluation.py` → `models/*.pkl`, `reports/evaluation_results/*.json` |
| Storage | SQLite `data/history.db` with redacted content |
""")

if meta:
    st.subheader("Models in use")
    st.markdown(f"""
- **Email/SMS:** TF-IDF (1–2-grams, {meta['email_model']['tfidf']['vocabulary_size']:,} terms) → **{meta['email_model']['selected_model']}**, trained on {meta['email_model']['dataset']['rows_after_dedup']:,} de-duplicated messages.
- **URL:** {len(meta['url_model']['features_used'])} static features → **{meta['url_model']['selected_model']}**, trained on {meta['url_model']['dataset']['rows']:,} URLs.
- Trained {meta['trained_at_utc']} UTC · scikit-learn {meta['sklearn_version']}.
""")
    st.info(meta["three_class_strategy"])

st.subheader("Datasets (public)")
st.markdown("""
- **Enron-Spam** e-mail corpus (spam/ham) — via the `MWiechmann/enron_spam_data` GitHub mirror.
- **SMS Spam Collection** (UCI) — via the `justmarkham/pycon-2016-tutorial` mirror.
- **PhishTank** verified phishing URLs (2008–2020 snapshot) and a benign URL list — via the `shreyagopal/Phishing-Website-Detection-by-Machine-Learning-Techniques` repository.
- **Top-domains list** (`zer0h/top-1000000-domains`) and the **Citizen Lab global test list** for legitimate URLs/reputation.

See `datasets/README.md` for details and licences/links.
""")

st.subheader("Safety and privacy")
st.markdown("""
- URLs are **never visited, resolved, downloaded or executed**; analysis is static string processing.
- Analysis runs locally; nothing is sent to external services.
- History stores only **redacted** content (e-mails, phone numbers, long numbers and URL paths masked).
""")
st.warning("This is an educational tool. It can make mistakes in both directions and must not be the only defence against phishing.")
