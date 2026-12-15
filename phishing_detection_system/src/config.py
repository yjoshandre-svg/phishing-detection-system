"""Central paths and constants."""
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = BASE_DIR / "datasets"
MODEL_DIR = BASE_DIR / "models"
REPORT_DIR = BASE_DIR / "reports"
EVAL_DIR = REPORT_DIR / "evaluation_results"
VIZ_DIR = REPORT_DIR / "visualizations"
VULN_DIR = REPORT_DIR / "vulnerability_assessment"
DATA_DIR = BASE_DIR / "data"          # runtime data (history database)
HISTORY_DB = DATA_DIR / "history.db"

EMAIL_MODEL_PATH = MODEL_DIR / "email_model.pkl"
EMAIL_VECTORIZER_PATH = MODEL_DIR / "email_vectorizer.pkl"
URL_MODEL_PATH = MODEL_DIR / "url_model.pkl"
METADATA_PATH = MODEL_DIR / "model_metadata.json"

RANDOM_STATE = 42
LABELS = ["SAFE", "SUSPICIOUS", "PHISHING"]
COLORS = {"SAFE": "#22c55e", "SUSPICIOUS": "#f59e0b", "PHISHING": "#ef4444", "INFO": "#3b82f6"}

for _d in (MODEL_DIR, EVAL_DIR, VIZ_DIR, VULN_DIR, DATA_DIR):
    _d.mkdir(parents=True, exist_ok=True)
