"""AI- and Machine Learning-Based Phishing Detection System – Streamlit entry point.

Run:  streamlit run app.py
"""
import streamlit as st

from src import config as C
from src import ui

st.set_page_config(page_title="PhishGuard AI", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
ui.inject_css()

if not (C.EMAIL_MODEL_PATH.exists() and C.URL_MODEL_PATH.exists()):
    st.error("Trained models were not found in `models/`. Run `python -m src.model_training` once, then restart the app.")
    st.stop()

pages = [
    st.Page("pages/dashboard.py", title="Dashboard", icon="📊", default=True),
    st.Page("pages/email_detection.py", title="Email / Message Detection", icon="✉️"),
    st.Page("pages/url_detection.py", title="URL Detection", icon="🔗"),
    st.Page("pages/history.py", title="Detection History", icon="🕘"),
    st.Page("pages/model_evaluation.py", title="Model Evaluation", icon="📈"),
    st.Page("pages/threat_analysis.py", title="Threat Analysis", icon="🧬"),
    st.Page("pages/recommendations.py", title="Security Recommendations", icon="🔐"),
    st.Page("pages/about.py", title="About the Project", icon="ℹ️"),
]
with st.sidebar:
    st.markdown("### 🛡️ PhishGuard AI")
    st.caption("AI/ML phishing detection · IT113")
pg = st.navigation(pages)
pg.run()
