import pandas as pd
import streamlit as st

from src import ui

ui.header("Model Evaluation", "All numbers are read from the evaluation files written by the actual training run (src/model_training.py)")
meta, em, ur = ui.load_results()
if not meta:
    st.error("No evaluation results found. Run `python -m src.model_training`.")
    st.stop()


def metric_table(res: dict, selected: str) -> pd.DataFrame:
    rows = []
    for name, m in res.items():
        rows.append({"Model": ("⭐ " if name == selected else "") + name, "Accuracy": m["accuracy"], "Precision": m["precision"],
                     "Recall": m["recall"], "F1-score": m["f1"], "ROC-AUC": m.get("roc_auc")})
    return pd.DataFrame(rows).set_index("Model")


def section(title, r, val_label, classes):
    st.subheader(title)
    sel = r["selected_model"]
    st.success(f"Selected model: **{sel}**, chosen by {r['selection_rule']}.")
    a, b = st.columns(2)
    with a:
        st.markdown(f"**{val_label}**")
        st.dataframe(metric_table(r["validation"], sel).style.format("{:.4f}"), width="stretch")
    with b:
        st.markdown("**Held-out test set** (used once, after selection)")
        st.dataframe(metric_table(r["test"], sel).style.format("{:.4f}"), width="stretch")
    c1, c2, c3 = st.columns([1.6, 1, 1.4])
    c1.pyplot(ui.fig_metric_compare(r["test"], "Model comparison (test set)"), width="stretch")
    c2.pyplot(ui.fig_confusion(r["test"][sel]["confusion_matrix"], f"Confusion matrix – {sel}"), width="stretch")
    with c3:
        st.markdown("**Classification report (test)**")
        st.code(r["test_classification_report"])
    tn, fp = r["test"][sel]["confusion_matrix"][0]; fn, tp = r["test"][sel]["confusion_matrix"][1]
    st.caption(f"Confusion matrix reading: {tn} true negatives, {fp} false positives (legitimate flagged), {fn} false negatives (missed threats), {tp} true positives.")
    st.markdown("**Three-class mapping (SAFE / SUSPICIOUS / PHISHING)**")
    th = r["thresholds"]
    st.caption(f"The datasets are binary, so the models are binary classifiers. P(malicious) is mapped to three tiers with thresholds chosen on validation data: "
               f"SAFE if p < {th['safe_below']}, PHISHING if p ≥ {th['phishing_at_or_above']}, otherwise SUSPICIOUS (needs human review). This is not a natively trained 3-class model.")
    tt = pd.DataFrame([{"Tier": k, "Test items": r["three_tier"][k]["count"], "Share": r["three_tier"][k]["share"],
                        "Actually malicious": r["three_tier"][k]["actual_malicious_rate"]} for k in ("SAFE", "SUSPICIOUS", "PHISHING")]).set_index("Tier")
    st.dataframe(tt.style.format({"Share": "{:.1%}", "Actually malicious": "{:.1%}"}), width="stretch")


tab_e, tab_u, tab_l = st.tabs(["Email / SMS model", "URL model", "Limitations & bias checks"])
with tab_e:
    section("Email / SMS model", em, "Validation set", None)
    st.markdown("**Per-source test performance**")
    ps = pd.DataFrame(em["per_source_test"]).T[["n_test", "accuracy", "precision", "recall", "f1"]]
    st.dataframe(ps.style.format({"accuracy": "{:.4f}", "precision": "{:.4f}", "recall": "{:.4f}", "f1": "{:.4f}"}), width="stretch")
    t1, t2 = st.columns(2)
    t1.markdown("**Strongest 'malicious' terms (Logistic Regression)**"); t1.write(", ".join(em["top_terms"]["malicious"]))
    t2.markdown("**Strongest 'legitimate' terms**"); t2.write(", ".join(em["top_terms"]["legitimate"]))
with tab_u:
    section("URL model", ur, "5-fold grouped cross-validation (out-of-fold)", None)
    imp = pd.Series(ur["feature_importance_rf"]).head(12)[::-1]
    st.markdown("**Top Random Forest feature importances**")
    st.bar_chart(imp, horizontal=True)
with tab_l:
    st.subheader("Bias checks and honest limitations")
    ab = ur["https_ablation"]
    st.markdown(f"""
- **Reputation feature is partly circular.** The legitimate root URLs were sampled from the same public top-domains list that supplies the `domain_rank_bucket` feature.
  Without that feature the Random Forest scores **F1 = {ab['random_forest_without_reputation_feature_test']['f1']:.4f}** (vs {ur['test'][ur['selected_model']]['f1']:.4f} with it). Treat the lexical-only figure as the more conservative estimate.
- **HTTPS is deliberately excluded.** In the data, {ab['https_share']['legitimate']:.0%} of legitimate vs {ab['https_share']['phishing']:.0%} of phishing URLs use HTTPS (collection-era artefact). Adding it lifts F1 to {ab['random_forest_with_https_feature_test']['f1']:.4f}, but it would teach "HTTPS ⇒ phishing", which is false today.
- **Independent legitimate sites are flagged more often.** Test false-positive rate by source: {', '.join(f"{k}: {v['predicted_phishing_rate']:.1%}" for k, v in ur['per_source_test'].items() if k != 'phishtank_2008_2020')}. The Citizen Lab list contains many obscure sites that are not in the popularity list.
- **Phishing data are 2008–2020 PhishTank URLs.** Current campaigns (QR phishing, fresh look-alike domains, abused cloud platforms) may differ.
- **Email model is trained on Enron-corpus spam and SMS spam.** These are mostly commercial spam, not modern credential-phishing. A rule layer therefore explains and can *escalate* verdicts; it never lowers an ML verdict.
- **Duplicate text rows were removed** before splitting to prevent leakage; the URL split is grouped by registered domain.
""")
    st.markdown("**URL test performance by length bucket** (length is the main confound between data sources)")
    lb = pd.DataFrame(ur["length_bucket_test"]).T
    st.dataframe(lb.style.format({"specificity": "{:.3f}", "recall": "{:.3f}"}, na_rep="–"), width="stretch")
