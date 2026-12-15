"""Evaluation helpers: metrics, confusion-matrix plots, three-tier thresholds."""
from __future__ import annotations

import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix, f1_score,
    precision_score, recall_score, roc_auc_score,
)


def binary_metrics(y_true, y_pred, y_score=None) -> dict:
    m = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
    }
    if y_score is not None:
        try:
            m["roc_auc"] = float(roc_auc_score(y_true, y_score))
        except ValueError:
            m["roc_auc"] = None
    return m


def report_text(y_true, y_pred, names=("legitimate", "malicious")) -> str:
    return classification_report(y_true, y_pred, target_names=list(names), digits=4, zero_division=0)


def select_thresholds(y_val, p_val, target_precision: float = 0.99):
    """Choose the SAFE / PHISHING probability cut-offs on *validation* data.

    * ``t_high``: smallest threshold such that flagged-PHISHING precision >= target.
    * ``t_low``:  largest threshold such that auto-SAFE negative predictive value >= target.
    Everything in between is SUSPICIOUS (needs human review).
    """
    y_val, p_val = np.asarray(y_val), np.asarray(p_val)
    grid = np.round(np.arange(0.02, 0.99, 0.01), 2)
    t_high = 0.95
    for t in grid:
        sel = p_val >= t
        if sel.sum() >= 20 and (y_val[sel] == 1).mean() >= target_precision:
            t_high = float(t)
            break
    t_low = 0.05
    for t in grid[::-1]:
        sel = p_val < t
        if sel.sum() >= 20 and (y_val[sel] == 0).mean() >= target_precision:
            t_low = float(t)
            break
    if t_low >= t_high:  # degenerate; fall back to a symmetric band around 0.5
        t_low, t_high = 0.3, 0.7
    return t_low, t_high


def tier(p: float, t_low: float, t_high: float) -> str:
    if p >= t_high:
        return "PHISHING"
    if p < t_low:
        return "SAFE"
    return "SUSPICIOUS"


def three_tier_summary(y_true, p, t_low, t_high) -> dict:
    y_true, p = np.asarray(y_true), np.asarray(p)
    tiers = np.array([tier(x, t_low, t_high) for x in p])
    out = {"thresholds": {"safe_below": t_low, "phishing_at_or_above": t_high}}
    n = len(tiers)
    for name in ("SAFE", "SUSPICIOUS", "PHISHING"):
        mask = tiers == name
        out[name] = {
            "count": int(mask.sum()),
            "share": float(mask.mean()) if n else 0.0,
            "actual_malicious_rate": float(y_true[mask].mean()) if mask.sum() else None,
        }
    return out


def plot_confusion(cm, title, path, labels=("Legitimate", "Malicious")):
    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(4.6, 3.8))
    sns.heatmap(np.array(cm), annot=True, fmt="d", cmap="Blues", cbar=False,
                xticklabels=labels, yticklabels=labels, ax=ax)
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual"); ax.set_title(title, fontsize=10)
    fig.tight_layout(); fig.savefig(path, dpi=140, facecolor="#0b1220"); plt.close(fig)


def plot_comparison(results: dict, title, path):
    import pandas as pd
    df = pd.DataFrame({k: {m: v[m] for m in ("accuracy", "precision", "recall", "f1")}
                       for k, v in results.items()}).T
    plt.style.use("dark_background")
    fig, ax = plt.subplots(figsize=(7.2, 3.8))
    df.plot(kind="bar", ax=ax, color=["#3b82f6", "#22c55e", "#f59e0b", "#a855f7"], width=0.8)
    lo = max(0.0, float(df.values.min()) - 0.05)
    ax.set_ylim(lo, 1.005); ax.set_title(title, fontsize=11); ax.set_ylabel("Score")
    ax.legend(loc="lower right", fontsize=8); plt.xticks(rotation=0)
    fig.tight_layout(); fig.savefig(path, dpi=140, facecolor="#0b1220"); plt.close(fig)
