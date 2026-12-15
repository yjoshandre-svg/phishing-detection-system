import streamlit as st

from src import ui
from src import threat_analysis as TA

ui.header("Security Recommendations", "Practical preventive actions against phishing")

res = st.session_state.get("last_result")
if res:
    st.markdown(f"#### For your latest detection: {ui.ICON[res['label']]} {res['label']}")
    for r in res["recommendations"]:
        st.markdown(f"- {r}")
    st.divider()

SECTIONS = {
    "✉️ Email security": [
        "Check the real sender address, not just the display name; look for look-alike domains.",
        "Be suspicious of unexpected attachments, especially .zip, .html, Office files asking to 'enable macros'.",
        "Never trust urgency: verify via a phone number or website you already know.",
        "Use spam/phishing filtering and SPF, DKIM and DMARC on organisational domains.",
    ],
    "🔗 URL verification": [
        "Hover (or long-press) to see the true destination before clicking.",
        "Read the domain from right to left: the registered domain sits just before the TLD (paypal.com.evil.top → evil.top).",
        "Treat shortened links, raw IP addresses and '@' in URLs as high risk; type official addresses manually or use bookmarks.",
        "HTTPS (padlock) only means encrypted, not trustworthy.",
    ],
    "🔑 Password protection": [
        "Use a unique, long passphrase for every account and store them in a password manager.",
        "Password managers auto-fill only on the correct domain, which helps expose fake login pages.",
        "Change a password immediately if you suspect it was entered on a fake page, and on every site where it was reused.",
    ],
    "📱 Multi-factor authentication": [
        "Enable MFA everywhere, preferring passkeys or authenticator apps/hardware keys over SMS codes.",
        "Never share one-time codes; no legitimate support agent will ask for them.",
        "Unexpected MFA prompts mean someone has your password: deny and reset it.",
    ],
    "🎓 User awareness": [
        "Pause on messages that create urgency, fear or promise rewards.",
        "Run regular phishing-awareness training and simulated exercises.",
        "Make reporting easy and blame-free: report suspicious messages to IT/security.",
    ],
    "🛡️ Phishing prevention (organisational)": [
        "Keep browsers, operating systems and email clients patched.",
        "Use web/DNS filtering and URL reputation services to block known malicious sites.",
        "Apply least-privilege access and have an incident-response plan for compromised accounts.",
    ],
    "🚨 If you already clicked or entered data": [
        "Disconnect from the network if you downloaded or ran something unexpected and run an antivirus scan.",
        "Change affected passwords from a clean device, revoke sessions, and enable MFA.",
        "Notify your bank or card issuer for financial data; report to your IT/security team and the impersonated organisation.",
        "Monitor accounts for unusual activity.",
    ],
}
for title, items in SECTIONS.items():
    with st.expander(title, expanded=title.startswith("✉️")):
        for i in items:
            st.markdown(f"- {i}")

st.markdown("<div class='note'>These recommendations are general good practice. For an actual incident at a school or workplace, follow your organisation's security procedures.</div>", unsafe_allow_html=True)
