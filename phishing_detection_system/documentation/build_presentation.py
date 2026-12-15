"""Build documentation/presentation.md and an editable PowerPoint (with speaker notes) from real results.

Run: python documentation/build_presentation.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pptx import Presentation  # noqa: E402
from pptx.dml.color import RGBColor  # noqa: E402
from pptx.util import Inches, Pt  # noqa: E402

from src import config as C  # noqa: E402

em = json.loads((C.EVAL_DIR / "email_results.json").read_text())
ur = json.loads((C.EVAL_DIR / "url_results.json").read_text())
es, us = em["selected_model"], ur["selected_model"]
et, ut = em["test"][es], ur["test"][us]
nr = ur["https_ablation"]["random_forest_without_reputation_feature_test"]["f1"]
V, S = C.VIZ_DIR, ROOT / "screenshots"
imp0 = list(ur["feature_importance_rf"].items())[0]

slides = [
    ("AI- and Machine Learning-Based Phishing Detection System", ["IT113 – Information Assurance and Security 2", "Caraga State University", "Threat Detection: Phishing Detection", "[Student name(s)] · [Section] · [Instructor]"], None,
     "Introduce the project: a working application that classifies emails, SMS and URLs as SAFE, SUSPICIOUS or PHISHING using machine learning, then explains and recommends."),
    ("Introduction", ["Phishing = impersonation to steal credentials, money or data", "Channels: e-mail, SMS, malicious links", "Our tool: local, explainable, ML-based detection", "URLs are analysed statically, never opened"], None,
     "Explain why phishing matters and that our tool analyses text and URL structure only. Stress the safety rule: no URL is ever visited."),
    ("Problem Statement", ["Users cannot reliably judge messages and links", "Blocklists lag behind new phishing domains", "Need: quick, explainable, privacy-preserving second opinion"], None,
     "State the problem: volume and sophistication of phishing vs. human judgement; we want a transparent tool, not a black box."),
    ("Objectives", ["1. Analyse datasets of legitimate and phishing e-mails, messages and URLs", "2. Build ML models to detect and classify phishing", "3. Evaluate performance and give security recommendations"], None,
     "Read the three official objectives and note that each maps to a part of the system: data, models, evaluation page and recommendations."),
    ("Scope and Limitations", ["In scope: e-mail/SMS text, URLs, 3-tier verdicts, explanations, history", "Out of scope: attachments, page content, live blocklists, authentication", "Data: PhishTank 2008-2020; Enron & SMS spam (not modern targeted phishing)", "Binary datasets → SUSPICIOUS via validated thresholds"], None,
     "Be upfront about limits: data age, spam-vs-phishing mismatch, and that the third class is a threshold mapping, not a trained 3-class model."),
    ("System Architecture", ["Streamlit UI → detectors → features → models", "Rule layer explains and can only raise verdicts", "SQLite history with redacted content", "Offline training pipeline; app loads saved models"], V / "architecture_diagram.png",
     "Walk through the layers top to bottom. Emphasise that the app loads saved joblib models and never retrains at start-up."),
    ("Dataset and Methodology", [f"E-mail/SMS: {em['dataset']['rows_after_dedup']:,} de-duplicated messages (Enron-Spam, UCI SMS)", f"URLs: {ur['dataset']['rows']:,} (PhishTank + benign lists + Citizen Lab + top-domains)", "Split: 60/20/20 text; URL 80/20 grouped by domain + 5-fold CV", "Selection on validation only; test set used once"], None,
     "Describe the public sources and the leakage controls: duplicates removed, domain-grouped split, vectorizer fitted on training data only. Mention that Kaggle/HF were unreachable, so no data were invented."),
    ("Machine Learning Algorithms", ["TF-IDF (1–2-grams) + Logistic Regression / Naive Bayes / Random Forest", "28 static URL features + LR / Gaussian NB / Random Forest", f"Selected: {es} (text), {us} (URL)", "Three tiers from probability thresholds chosen on validation data"], None,
     "Explain why each algorithm was compared and which won on validation F1. Clarify: models are binary; SUSPICIOUS is the uncertain band between two thresholds."),
    ("System Features", ["Dashboard with live statistics and charts", "Email/Message and URL detection with explanations", "History with redaction and clear", "Model evaluation, threat analysis, recommendations, about"], S / "05_dashboard.png",
     "Show the eight pages. Every statistic on the dashboard comes from the history database; nothing is hard-coded."),
    ("System Workflow", ["Input → Preprocess → ML analysis → Classify → Explain → Recommend → Save history"], V / "workflow_diagram.png",
     "Walk through the seven workflow steps, which the application implements exactly in this order."),
    ("Live Demonstration", ["1. Paste the credential-phishing e-mail → PHISHING, indicators, advice", "2. Paste a normal SMS → SAFE", "3. URL with brand in sub-domain → PHISHING", "4. Dashboard and history update; clear history"], S / "02_email_detection_phishing.png",
     "Run the demo live: command is 'streamlit run app.py'. Use the built-in samples. Point out the ML-vs-final verdict line and the note that confidence is not a guarantee."),
    ("Model Evaluation", [f"E-mail/SMS ({es}) test: acc {et['accuracy']:.3f} · prec {et['precision']:.3f} · rec {et['recall']:.3f} · F1 {et['f1']:.3f}", f"URL ({us}) test: acc {ut['accuracy']:.3f} · prec {ut['precision']:.3f} · rec {ut['recall']:.3f} · F1 {ut['f1']:.3f}", f"URL lexical-only (no reputation feature): F1 {nr:.3f}", f"False positives on independent legit list: {ur['per_source_test']['citizenlab_test_list']['predicted_phishing_rate']*100:.0f}%"], V / "url_confusion_matrix.png",
     "Present real numbers and the honesty points: the reputation feature is partly circular, so the lexical-only F1 is the conservative estimate; independent legitimate sites are flagged more often."),
    ("Threat Analysis", ["Indicators: urgency, threats, credential/sensitive requests, lures, impersonation, risky links", "URL: IP host, '@', shortener, brand in sub-domain, keywords, punycode", "Consequences: account takeover, financial loss, identity theft, malware"], S / "10_threat_analysis.png",
     "Explain that each verdict includes evidence snippets, consequences and a risk level. Mention the development finding: our first URL model learned a data artefact, which we diagnosed and corrected."),
    ("Security Recommendations", ["Verify via a second channel; never click unexpected links", "Password manager + unique passwords", "MFA (passkeys / authenticator / hardware keys)", "Report suspicious messages; keep software patched", "Treat SUSPICIOUS as 'verify first'"], None,
     "Give practical advice; relate it to results: HTTPS and familiar brand names are not proof of legitimacy."),
    ("Conclusion", ["Working, tested, explainable phishing detector", "37 automated tests, 10/10 scenarios, 31/31 UI checks", "Honest limits: data age, reputation circularity, false positives", "Next: fresh data, calibration, header/attachment analysis"], None,
     "Summarise achievements and limits. Thank the audience and invite questions."),
]

# ---- Markdown version
md = ["# Final Presentation – AI- and Machine Learning-Based Phishing Detection System", ""]
for i, (title, bullets, img, notes) in enumerate(slides, 1):
    md += [f"## Slide {i}: {title}", ""] + [f"- {b}" for b in bullets]
    if img:
        md += ["", f"*Visual: `{Path(img).relative_to(ROOT)}`*"]
    md += ["", f"**Speaker notes:** {notes}", ""]
(ROOT / "documentation" / "presentation.md").write_text("\n".join(md))

# ---- PPTX
BG, PANEL, FG, MUTED, BLUE = RGBColor(0x0B, 0x12, 0x20), RGBColor(0x11, 0x1A, 0x2E), RGBColor(0xE5, 0xE7, 0xEB), RGBColor(0x94, 0xA3, 0xB8), RGBColor(0x3B, 0x82, 0xF6)
prs = Presentation(); prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
blank = prs.slide_layouts[6]


def tb(slide, x, y, w, h, text, size, color=FG, bold=False):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h)); tf = box.text_frame; tf.word_wrap = True
    p = tf.paragraphs[0]; r = p.add_run(); r.text = text; r.font.size = Pt(size); r.font.bold = bold; r.font.color.rgb = color; r.font.name = "Calibri"
    return tf


for i, (title, bullets, img, notes) in enumerate(slides, 1):
    s = prs.slides.add_slide(blank)
    s.background.fill.solid(); s.background.fill.fore_color.rgb = BG
    bar = s.shapes.add_shape(1, 0, 0, Inches(0.18), prs.slide_height); bar.fill.solid(); bar.fill.fore_color.rgb = BLUE; bar.line.fill.background()
    if i == 1:
        tb(s, 0.9, 2.0, 11.5, 1.8, title, 40, FG, True)
        tf = tb(s, 0.9, 4.0, 11.5, 2.5, bullets[0], 20, MUTED)
        for b in bullets[1:]:
            p = tf.add_paragraph(); r = p.add_run(); r.text = b; r.font.size = Pt(20); r.font.color.rgb = MUTED; r.font.name = "Calibri"
    else:
        tb(s, 0.7, 0.4, 12, 0.9, title, 32, FG, True)
        w = 6.0 if img else 11.8
        tf = tb(s, 0.7, 1.5, w, 5.4, "• " + bullets[0], 20)
        for b in bullets[1:]:
            p = tf.add_paragraph(); p.space_before = Pt(10); r = p.add_run(); r.text = "• " + b; r.font.size = Pt(20); r.font.color.rgb = FG; r.font.name = "Calibri"
        if img and Path(img).exists():
            from PIL import Image
            iw, ih = Image.open(img).size
            maxw, maxh = (6.3 if title not in ("System Workflow",) else 12.0), (5.4 if title not in ("System Workflow",) else 3.5)
            sc = min(maxw / (iw / 100), maxh / (ih / 100)) / 100 * 100
            wi = min(maxw, maxh * iw / ih)
            if title == "System Workflow":
                s.shapes.add_picture(str(img), Inches(0.7), Inches(3.0), width=Inches(wi))
            else:
                s.shapes.add_picture(str(img), Inches(6.9), Inches(1.5), width=Inches(wi))
    tb(s, 0.7, 7.0, 12, 0.4, f"PhishGuard AI · IT113 · {i}/{len(slides)}", 10, MUTED)
    s.notes_slide.notes_text_frame.text = notes
prs.save(ROOT / "documentation" / "presentation.pptx")
print("slides:", len(slides), "→ documentation/presentation.pptx, presentation.md")
