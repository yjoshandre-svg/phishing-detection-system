import streamlit as st

from src import config as C
from src import history, ui

ui.header("Security Dashboard", "Live statistics from your analysis history and the trained models")
df = history.all_rows()
s = history.stats()

c = st.columns(5)
with c[0]: ui.kpi("Emails / messages analysed", s["text"], ui.COLOR["INFO"])
with c[1]: ui.kpi("URLs analysed", s["url"], ui.COLOR["INFO"])
with c[2]: ui.kpi("Safe", s["SAFE"], ui.COLOR["SAFE"])
with c[3]: ui.kpi("Suspicious", s["SUSPICIOUS"], ui.COLOR["SUSPICIOUS"])
with c[4]: ui.kpi("Phishing", s["PHISHING"], ui.COLOR["PHISHING"])
st.write("")

if df.empty:
    st.info("No detections yet. Use **Email / Message Detection** or **URL Detection** to analyse content; this dashboard fills in automatically.")
else:
    a, b = st.columns(2)
    a.pyplot(ui.fig_classes(s), width="stretch")
    b.pyplot(ui.fig_by_type(df), width="stretch")
    if len(df) >= 2:
        st.pyplot(ui.fig_timeline(df), width="stretch")
    flagged = (s["SUSPICIOUS"] + s["PHISHING"]) / s["total"] * 100
    st.caption(f"{s['total']} total detections · {flagged:.0f}% flagged as suspicious or phishing")

    st.subheader("Recent analysis history")
    recent = df.head(8).copy()
    recent["Type"] = recent["kind"].map({"text": "Email/Message", "url": "URL"})
    recent["Time"] = recent["ts"].dt.strftime("%Y-%m-%d %H:%M:%S")
    st.dataframe(recent[["Time", "Type", "content", "label", "risk"]].rename(columns={"content": "Content (redacted)", "label": "Classification", "risk": "Risk"}),
                 hide_index=True, width="stretch")

st.subheader("Model performance overview")
meta, em, ur = ui.load_results()
if meta:
    e, u = meta["email_model"], meta["url_model"]
    m1, m2 = st.columns(2)
    with m1:
        st.markdown(f"**Email/SMS model** — {e['selected_model']}")
        t = e["test_metrics"]
        x = st.columns(4)
        x[0].metric("Accuracy", f"{t['accuracy']*100:.2f}%"); x[1].metric("Precision", f"{t['precision']*100:.2f}%")
        x[2].metric("Recall", f"{t['recall']*100:.2f}%"); x[3].metric("F1", f"{t['f1']*100:.2f}%")
    with m2:
        st.markdown(f"**URL model** — {u['selected_model']}")
        t = u["test_metrics"]
        x = st.columns(4)
        x[0].metric("Accuracy", f"{t['accuracy']*100:.2f}%"); x[1].metric("Precision", f"{t['precision']*100:.2f}%")
        x[2].metric("Recall", f"{t['recall']*100:.2f}%"); x[3].metric("F1", f"{t['f1']*100:.2f}%")
    st.caption(f"Held-out test-set metrics from training run {meta['trained_at_utc']} (scikit-learn {meta['sklearn_version']}). See **Model Evaluation** for details and limitations.")
