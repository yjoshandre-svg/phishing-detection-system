import streamlit as st

from src import email_detector, history, ui

ui.header("Email / Message Detection", "Paste an email or SMS. It is analysed locally by the trained model plus a phishing-indicator rule layer")

EXAMPLES = {
    "— choose an example —": "",
    "Legitimate email": "Hi Sarah, attached are the minutes from Tuesday's project meeting. Let me know if I missed anything. The next sync is Thursday at 2pm in room 4B. Thanks, Mark",
    "Credential phishing email": "Dear customer, your PayPal account has been suspended due to unusual activity. Please verify your password and login credentials immediately by clicking here: http://paypal-secure-login.example-verify.top/signin or your account will be closed.",
    "Urgent SMS": "URGENT: Your bank account will be locked within 24 hours. Act now to avoid penalties!",
    "SMS with shortened link": "Package pending. Confirm your delivery details here: http://bit.ly/3xYzAbC",
    "Legitimate SMS": "Hey, are we still meeting at 6 for dinner? I'll be at the mall by 5:30.",
}


def _load_example():
    st.session_state["email_text"] = EXAMPLES[st.session_state["email_example"]]


def _clear():
    st.session_state["email_text"] = ""
    st.session_state["email_example"] = "— choose an example —"
    st.session_state.pop("last_email", None)


st.selectbox("Load a sample", list(EXAMPLES), key="email_example", on_change=_load_example)
text = st.text_area("Email or message content", key="email_text", height=210, placeholder="Paste the full email (subject + body) or the SMS text here…")
c1, c2, _ = st.columns([1, 1, 4])
analyze = c1.button("🔍 Analyze", type="primary", width="stretch")
c2.button("Clear", on_click=_clear, width="stretch")

if analyze:
    if not text.strip():
        st.warning("Please paste some email or message text first.")
    else:
        try:
            with st.spinner("Preprocessing → ML analysis → threat classification…"):
                res = email_detector.analyze_text(text)
                history.add(res)           # step 7: save history (updates dashboard)
            st.session_state["last_email"] = res
            st.session_state["last_result"] = res
        except Exception as exc:
            st.error(f"Analysis failed: {exc}")

if "last_email" in st.session_state:
    st.divider()
    ui.render_result(st.session_state["last_email"])
    st.caption("Saved to Detection History (content redacted).")
