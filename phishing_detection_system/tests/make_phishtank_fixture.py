"""Create tests/data/phishtank_heldout_sample.json.

Picks 20 phishing URLs, with a fixed random seed, from the PhishTank records that fall in the
domain-disjoint TEST split used by src/model_training.py (so the model never saw their domains
during training). URLs are only stored as text; they are never visited.

Run:  python tests/make_phishtank_fixture.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402

from src import config as C  # noqa: E402
from src.model_training import RS, _group_split, load_url_data  # noqa: E402

df = load_url_data()
_, te = _group_split(df, 0.2, RS)
ph = te[te["source"] == "phishtank_2008_2020"][["url"]].drop_duplicates()
meta = pd.read_csv(C.DATASET_DIR / "urls" / "phishtank_online_valid.csv", usecols=["phish_id", "url", "phish_detail_url", "submission_time", "verified"])
ph = ph.merge(meta.drop_duplicates("url"), on="url", how="left").sample(20, random_state=7)
out = ROOT / "tests" / "data"
out.mkdir(exist_ok=True)
(out / "phishtank_heldout_sample.json").write_text(json.dumps(ph.to_dict("records"), indent=2, default=str))
print(ph[["phish_id", "url"]].to_string(index=False, max_colwidth=90))
