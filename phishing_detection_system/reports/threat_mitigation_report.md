# Threat Mitigation Report

*IT113 – Phishing Detection System · 2026-12-15*

## 1. Email security
* Check the real sender address and Reply-To; beware look-alike domains.
* Treat unexpected attachments (zip, html, Office files requesting macros) as hostile.
* Organisations: enforce SPF, DKIM and DMARC; use a mail gateway with attachment sandboxing; tag external senders.

## 2. URL verification
* Hover/long-press to see the real destination; read the domain right-to-left (the registered domain is just before the TLD).
* Treat IP-address hosts, `@` in URLs, punycode, shorteners and brand names in sub-domains as high-risk; type official addresses or use bookmarks.
* HTTPS only means *encrypted*, not *trustworthy*.
* Organisations: DNS/web filtering with reputation feeds; link rewriting/sandboxing.

## 3. Password protection
* Unique passphrases per account in a password manager (auto-fill only on the correct domain helps expose fake pages).
* After any suspected exposure change the password from a clean device and on every site that reused it.

## 4. Multi-factor authentication
* Enable MFA everywhere; prefer passkeys / FIDO2 security keys / authenticator apps over SMS codes.
* Never share one-time codes; unexpected MFA prompts mean the password is already compromised: deny and reset.

## 5. User awareness
* Pause on urgency, fear or rewards. Verify through a channel you already trust.
* Regular training and simulated phishing exercises; blame-free, easy reporting to IT/security.

## 6. Phishing prevention
* Patch browsers, OS and mail clients; least privilege; separate admin accounts; incident-response playbook (isolate, reset credentials, revoke sessions, notify, monitor).
* Use this tool as a *second opinion*, not a gate: scores are probabilities.

## 7. Security recommendations from this project's findings
1. Treat SUSPICIOUS as "verify first" rather than "safe" or "malicious" (the tier holds the uncertain cases).
2. Do not rely on HTTPS or a familiar brand name as evidence of legitimacy.
3. Expect more false alarms for small, unfamiliar legitimate sites (27.8% flagged in the independent test list).
4. Retrain on current data regularly; 2008–2020 URLs do not reflect today's campaigns.
5. Combine detection with MFA, DMARC and awareness training.
