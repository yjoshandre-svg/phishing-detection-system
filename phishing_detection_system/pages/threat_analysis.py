import pandas as pd
import streamlit as st

from src import history, ui
from src import threat_analysis as TA

ui.header("Threat Analysis", "Detailed threat report for your latest detection, indicator statistics across your history, and a phishing threat reference")

tab1, tab2, tab3 = st.tabs(["Latest detection report", "Indicator statistics", "Threat reference"])
with tab1:
    res = st.session_state.get("last_result")
    if not res:
        st.info("Run an Email/Message or URL analysis first. Its full threat report will appear here.")
    else:
        st.caption("Analysed item: " + history.redact(res["input"], res["kind"]))
        ui.render_result(res)

with tab2:
    df = history.all_rows()
    if df.empty:
        st.info("No history yet. Indicator statistics are computed from stored detections.")
    else:
        import json
        from collections import Counter
        cnt = Counter()
        for js in df["indicators"].dropna():
            cnt.update(json.loads(js))
        names = {k: v[1] for k, v in TA.RULES.items()}
        names.update({"suspicious_link": "Suspicious link", "link_mismatch": "Link text ≠ destination", "brand": "Brand referenced", "formatting": "Excess '!'/CAPS"})
        if cnt:
            s = pd.Series({names.get(k, k.replace("_", " ").capitalize()): v for k, v in cnt.items()}).sort_values()
            st.markdown("**Most frequent indicators across all detections**")
            st.bar_chart(s, horizontal=True)
        else:
            st.success("No phishing indicators have been recorded so far.")
        risk = df.groupby(["risk"]).size().reindex(["Low", "Medium", "High", "Critical"], fill_value=0)
        st.markdown("**Risk level distribution**")
        st.bar_chart(risk)

with tab3:
    st.markdown("### Common phishing indicators")
    rows = [{"Indicator": v[1], "Severity": v[0], "Why it matters": v[3]} for v in TA.RULES.values()]
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.markdown("### URL indicators")
    st.dataframe(pd.DataFrame([
        {"Indicator": "IP address instead of domain", "Why it matters": "Legitimate services use registered domain names."},
        {"Indicator": "URL shortener", "Why it matters": "Hides the real destination."},
        {"Indicator": "Brand name in sub-domain/path", "Why it matters": "e.g. paypal.com.evil.top is on evil.top, not PayPal."},
        {"Indicator": "Many sub-domains / hyphens / long URL", "Why it matters": "Used to bury or imitate the real domain."},
        {"Indicator": "Sensitive keywords (login, verify, update…)", "Why it matters": "Typical of credential-harvesting pages."},
        {"Indicator": "Punycode (xn--)", "Why it matters": "Look-alike (homograph) domains."},
        {"Indicator": "Higher-risk TLD", "Why it matters": "Some TLDs are over-represented in abuse."},
    ]), hide_index=True, width="stretch")
    st.markdown("### Potential consequences")
    for c in TA.CONSEQUENCES["text"]["PHISHING"]:
        st.markdown(f"- {c}")
