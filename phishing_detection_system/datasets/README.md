# Datasets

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

Dataset checksums used for the shipped models are in `models/model_metadata.json` (`dataset_files_sha256_16`). Generated 2026-12-15.
