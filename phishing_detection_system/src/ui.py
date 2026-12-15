"""Shared Streamlit UI helpers: theme CSS, result cards, charts."""
from __future__ import annotations

import html
import json

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
import streamlit as st

from src import config as C

BG, PANEL, TEXT, MUTED = "#0b1220", "#111a2e", "#e5e7eb", "#94a3b8"
CSS = f"""
<style>
.block-container {{padding-top: 2rem; max-width: 1200px;}}
h1, h2, h3 {{letter-spacing: -0.01em;}}
.page-title {{font-size: 1.9rem; font-weight: 700; margin-bottom: .1rem;}}
.page-sub {{color: {MUTED}; margin-bottom: 1.2rem;}}
.card {{background: {PANEL}; border: 1px solid #1f2a44; border-radius: 14px; padding: 1.1rem 1.3rem; margin-bottom: .9rem;}}
.kpi {{background: {PANEL}; border: 1px solid #1f2a44; border-left-width: 5px; border-radius: 12px; padding: .9rem 1.1rem;}}
.kpi .v {{font-size: 2rem; font-weight: 700; line-height: 1.1;}}
.kpi .l {{color: {MUTED}; font-size: .85rem; text-transform: uppercase; letter-spacing: .06em;}}
.badge {{display:inline-block; padding: .25rem .8rem; border-radius: 999px; font-weight: 700; letter-spacing: .06em; font-size: .9rem;}}
.verdict {{border-radius: 16px; padding: 1.2rem 1.5rem; border: 1px solid; margin-bottom: 1rem;}}
.verdict .big {{font-size: 2.1rem; font-weight: 800; letter-spacing: .04em; line-height: 1.1;}}
.ind {{border-left: 4px solid; padding: .45rem .8rem; margin: .35rem 0; background: #0e1629; border-radius: 0 8px 8px 0;}}
.ind .t {{font-weight: 600;}} .ind .d {{color: {MUTED}; font-size: .9rem;}} .ind code {{font-size: .8rem;}}
.note {{border: 1px dashed #334155; border-radius: 10px; padding: .6rem .9rem; color: {MUTED}; font-size: .88rem;}}
section[data-testid="stSidebar"] {{border-right: 1px solid #1f2a44;}}
</style>
"""
COLOR = {"SAFE": C.COLORS["SAFE"], "SUSPICIOUS": C.COLORS["SUSPICIOUS"], "PHISHING": C.COLORS["PHISHING"], "INFO": C.COLORS["INFO"]}
SEV_COLOR = {"high": COLOR["PHISHING"], "medium": COLOR["SUSPICIOUS"], "low": "#eab308", "info": COLOR["INFO"]}
ICON = {"SAFE": "✅", "SUSPICIOUS": "⚠️", "PHISHING": "🚨"}


def inject_css():
    st.markdown(CSS, unsafe_allow_html=True)


def header(title: str, sub: str = ""):
    st.markdown(f"<div class='page-title'>{html.escape(title)}</div><div class='page-sub'>{html.escape(sub)}</div>", unsafe_allow_html=True)


def kpi(label: str, value, color: str = COLOR["INFO"]):
    st.markdown(f"<div class='kpi' style='border-left-color:{color}'><div class='l'>{html.escape(label)}</div><div class='v'>{value}</div></div>", unsafe_allow_html=True)


def _safe(s) -> str:
    return html.escape(str(s), quote=True)


def render_result(res: dict):
    """Full result view: verdict card, probability, indicators, explanation, consequences, recommendations."""
    lab = res["label"]; col = COLOR[lab]
    p = res["ml_probability"] * 100
    st.markdown(
        f"<div class='verdict' style='border-color:{col}; background:{col}1a'>"
        f"<div style='color:{MUTED}; font-size:.8rem; text-transform:uppercase; letter-spacing:.08em'>Threat classification</div>"
        f"<div class='big' style='color:{col}'>{ICON[lab]} {lab}</div>"
        f"<div style='margin-top:.4rem'>Risk level: <b>{_safe(res['risk'])}</b> &nbsp;·&nbsp; "
        f"ML malicious probability: <b>{p:.1f}%</b> &nbsp;·&nbsp; Model: {_safe(res['model_name'])}</div></div>",
        unsafe_allow_html=True)
    c1, c2 = st.columns([1, 1])
    with c1:
        st.caption("Malicious probability from the trained model")
        st.progress(min(max(res["ml_probability"], 0.0), 1.0))
    with c2:
        if res["escalated"]:
            st.warning(f"ML verdict was **{res['ml_label']}**; rule-based indicators raised the final verdict to **{lab}**. " + " ".join(res["escalation_reasons"]))
        else:
            st.info(f"ML verdict and final verdict agree: **{lab}**.")
    st.markdown("<div class='note'>Confidence scores are estimates, not guarantees. A SAFE result does not prove that content is harmless, "
                "and a PHISHING result should be verified through a trusted channel.</div>", unsafe_allow_html=True)

    tabs = st.tabs(["Indicators", "Explanation", "Potential consequences", "Recommendations"] + (["Links found"] if res["kind"] == "text" else ["Extracted features"]))
    with tabs[0]:
        inds = [i for i in res["indicators"]]
        if not inds:
            st.success("No phishing indicators were found by the rule layer.")
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        for i in sorted(inds, key=lambda x: order.get(x["severity"], 9)):
            ev = f"<div class='d'><code>{_safe(i['evidence'])}</code></div>" if i.get("evidence") else ""
            st.markdown(f"<div class='ind' style='border-color:{SEV_COLOR[i['severity']]}'><span class='t'>{_safe(i['indicator'])}</span> "
                        f"<span style='color:{SEV_COLOR[i['severity']]}; font-size:.75rem; text-transform:uppercase'>{i['severity']}</span>"
                        f"<div class='d'>{_safe(i['detail'])}</div>{ev}</div>", unsafe_allow_html=True)
    with tabs[1]:
        st.markdown(res["explanation"])
    with tabs[2]:
        for c in res["consequences"]:
            st.markdown(f"- {c}")
    with tabs[3]:
        for r in res["recommendations"]:
            st.markdown(f"- {r}")
    with tabs[4]:
        if res["kind"] == "text":
            if not res["links"]:
                st.write("No links found in the message.")
            for l in res["links"]:
                tag = f" — URL model: **{l['ml_label']}** ({l['ml_probability']*100:.0f}%)" if "ml_label" in l else ""
                st.markdown(f"- `{l['url'][:100]}`{tag}" + (f"  \n  flags: {', '.join(l['flags'])}" if l.get("flags") else ""))
            st.caption("Links are analysed as text only. They are never opened, resolved or downloaded.")
        else:
            f = res["features"]
            st.dataframe({"feature": list(f.keys()), "value": [round(v, 3) if isinstance(v, float) else v for v in f.values()]}, hide_index=True, width="stretch")
            st.caption("`https` is shown for information but is not a model input (see About → limitations).")


# ------------------------------------------------------------------ charts
def _style():
    plt.style.use("dark_background")
    plt.rcParams.update({"axes.facecolor": PANEL, "figure.facecolor": PANEL, "axes.edgecolor": "#334155", "grid.color": "#1f2a44",
                         "axes.spines.top": False, "axes.spines.right": False, "font.size": 9})


def fig_classes(stats: dict):
    _style()
    fig, ax = plt.subplots(figsize=(4.4, 3.1))
    vals = [stats[k] for k in C.LABELS]
    bars = ax.bar(C.LABELS, vals, color=[COLOR[k] for k in C.LABELS], width=.6)
    ax.bar_label(bars, padding=2)
    ax.set_ylabel("Detections"); ax.set_title("Detections by classification", fontsize=10)
    ax.yaxis.get_major_locator().set_params(integer=True)
    fig.tight_layout(); return fig


def fig_by_type(df):
    _style()
    ct = df.groupby(["kind", "label"]).size().unstack(fill_value=0).reindex(columns=C.LABELS, fill_value=0)
    ct.index = ["Email/Message" if k == "text" else "URL" for k in ct.index]
    fig, ax = plt.subplots(figsize=(4.4, 3.1))
    ct.plot(kind="bar", stacked=True, ax=ax, color=[COLOR[k] for k in C.LABELS], width=.55, legend=False)
    ax.set_xlabel(""); ax.set_ylabel("Detections"); ax.set_title("Classification by detection type", fontsize=10)
    ax.legend(C.LABELS, fontsize=7, frameon=False); plt.xticks(rotation=0)
    ax.yaxis.get_major_locator().set_params(integer=True)
    fig.tight_layout(); return fig


def fig_timeline(df):
    _style()
    d = df.copy(); d["slot"] = d["ts"].dt.floor("h")
    ct = d.groupby(["slot", "label"]).size().unstack(fill_value=0).reindex(columns=C.LABELS, fill_value=0).sort_index().tail(24)
    ct.index = [t.strftime("%b %d %H:00") for t in ct.index]
    fig, ax = plt.subplots(figsize=(9, 2.8))
    ct.plot(kind="bar", stacked=True, ax=ax, color=[COLOR[k] for k in C.LABELS], width=.6, legend=False)
    ax.set_xlabel(""); ax.set_ylabel("Detections"); ax.set_title("Detections over time (per hour)", fontsize=10)
    ax.legend(C.LABELS, fontsize=7, frameon=False, ncol=3); plt.xticks(rotation=0)
    ax.yaxis.get_major_locator().set_params(integer=True)
    fig.tight_layout(); return fig


def fig_confusion(cm, title):
    import numpy as np
    _style()
    fig, ax = plt.subplots(figsize=(3.6, 3.1))
    sns.heatmap(np.array(cm), annot=True, fmt="d", cmap="Blues", cbar=False, ax=ax, xticklabels=["Legit", "Malicious"], yticklabels=["Legit", "Malicious"])
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual"); ax.set_title(title, fontsize=9)
    fig.tight_layout(); return fig


def fig_metric_compare(results: dict, title):
    import pandas as pd
    _style()
    df = pd.DataFrame({k: {m: v[m] for m in ("accuracy", "precision", "recall", "f1")} for k, v in results.items()}).T
    fig, ax = plt.subplots(figsize=(6.4, 3.2))
    df.plot(kind="bar", ax=ax, color=["#3b82f6", "#22c55e", "#f59e0b", "#a855f7"], width=.8)
    ax.set_ylim(max(0, df.values.min() - .05), 1.0); ax.set_title(title, fontsize=10); plt.xticks(rotation=0, fontsize=8)
    ax.legend(fontsize=7, frameon=False, ncol=4, loc="lower center")
    fig.tight_layout(); return fig


def load_results():
    meta = json.loads(C.METADATA_PATH.read_text()) if C.METADATA_PATH.exists() else None
    em = json.loads((C.EVAL_DIR / "email_results.json").read_text()) if (C.EVAL_DIR / "email_results.json").exists() else None
    ur = json.loads((C.EVAL_DIR / "url_results.json").read_text()) if (C.EVAL_DIR / "url_results.json").exists() else None
    return meta, em, ur
