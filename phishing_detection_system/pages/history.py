import streamlit as st

from src import history, ui

ui.header("Detection History", "Every analysis is stored with redacted content: e-mail addresses, phone numbers, long numbers and URL paths are masked")
df = history.all_rows()

if df.empty:
    st.info("History is empty. Run an analysis and it will appear here.")
else:
    f1, f2, f3 = st.columns(3)
    kinds = f1.multiselect("Type", ["Email/Message", "URL"], default=["Email/Message", "URL"])
    labels = f2.multiselect("Classification", ["SAFE", "SUSPICIOUS", "PHISHING"], default=["SAFE", "SUSPICIOUS", "PHISHING"])
    q = f3.text_input("Search content")
    v = df.copy()
    v["Type"] = v["kind"].map({"text": "Email/Message", "url": "URL"})
    v = v[v["Type"].isin(kinds) & v["label"].isin(labels)]
    if q:
        v = v[v["content"].str.contains(q, case=False, regex=False)]
    v["Date/Time"] = v["ts"].dt.strftime("%Y-%m-%d %H:%M:%S")
    v["ML prob."] = (v["probability"] * 100).round(1).astype(str) + "%"
    out = v[["Date/Time", "Type", "content", "label", "risk", "ML prob."]].rename(columns={"content": "Analyzed content (redacted)", "label": "Classification", "risk": "Risk"})
    st.dataframe(out, hide_index=True, width="stretch")
    st.caption(f"Showing {len(out)} of {len(df)} records")
    d1, d2 = st.columns([1, 1])
    d1.download_button("⬇️ Export CSV", out.to_csv(index=False).encode(), "detection_history.csv", "text/csv")
    with d2:
        with st.popover("🗑️ Clear history"):
            st.write("Delete **all** stored detection records? This cannot be undone.")
            if st.button("Yes, clear everything", type="primary"):
                history.clear()
                st.session_state.pop("last_email", None); st.session_state.pop("last_url", None); st.session_state.pop("last_result", None)
                st.rerun()
