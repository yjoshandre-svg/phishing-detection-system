import streamlit as st

from src import history, ui, url_detector
from src.feature_extraction import InvalidURL

ui.header("URL Detection", "Static analysis only. The URL is parsed as text and is never opened, resolved or downloaded")

EXAMPLES = {
    "— choose an example —": "",
    "Legitimate: python.org": "https://www.python.org/downloads/",
    "Suspicious keywords": "http://example-bank.com/account/verify/password/login.php",
    "IP address host": "http://192.168.10.5/login/verify",
    "Brand impersonation": "http://paypal.com.account-verify.top/webscr?cmd=_login",
    "Shortened link": "https://bit.ly/3xYzAbC",
}


def _load_example():
    st.session_state["url_text"] = EXAMPLES[st.session_state["url_example"]]


def _clear():
    st.session_state["url_text"] = ""
    st.session_state["url_example"] = "— choose an example —"
    st.session_state.pop("last_url", None)


st.selectbox("Load a sample", list(EXAMPLES), key="url_example", on_change=_load_example)
url = st.text_input("URL to analyse", key="url_text", placeholder="https://example.com/login")
c1, c2, _ = st.columns([1, 1, 4])
analyze = c1.button("🔍 Analyze", type="primary", width="stretch")
c2.button("Clear", on_click=_clear, width="stretch")

if analyze:
    if not url.strip():
        st.warning("Please enter a URL.")
    else:
        try:
            with st.spinner("Validating → extracting features → ML analysis…"):
                res = url_detector.analyze_url(url)
                history.add(res)
            st.session_state["last_url"] = res
            st.session_state["last_result"] = res
        except InvalidURL as exc:
            st.error(f"That doesn't look like a valid URL: {exc}")
        except Exception as exc:
            st.error(f"Analysis failed: {exc}")

if "last_url" in st.session_state:
    st.divider()
    ui.render_result(st.session_state["last_url"])
    st.caption("Saved to Detection History (URL path and query redacted).")
