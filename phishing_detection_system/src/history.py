"""Detection history stored in SQLite with redacted content (the raw message is never stored)."""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime

import pandas as pd

from src import config as C

_URL = re.compile(r"(?i)\b((?:https?://|www\.)?)([a-z0-9][a-z0-9.-]*\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(/[^\s]*)?")
_EMAIL = re.compile(r"(?i)\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_LONG = re.compile(r"\d{5,}")
_PHONE = re.compile(r"(?<!\w)\+?\d[\d\-\s().]{7,}\d")


def redact(text: str, kind: str = "text", limit: int = 140) -> str:
    """Mask e-mail addresses, phone/long numbers and URL paths/queries; truncate."""
    t = text or ""
    t = _EMAIL.sub("[email]", t)
    if kind == "url":
        m = _URL.match(t.strip())
        if m:
            t = f"{m.group(1)}{m.group(2)}" + ("/[path redacted]" if m.group(3) and len(m.group(3)) > 1 else "")
    else:
        t = _URL.sub(lambda m: f"{m.group(1)}{m.group(2)}" + ("/[…]" if m.group(3) and len(m.group(3)) > 1 else ""), t)
    t = _PHONE.sub("[phone]", t)
    t = _LONG.sub("[number]", t)
    t = re.sub(r"\s+", " ", t).strip()
    return t[:limit] + ("…" if len(t) > limit else "")


@contextmanager
def _conn():
    con = sqlite3.connect(C.HISTORY_DB)
    try:
        con.execute("""CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, kind TEXT NOT NULL, content TEXT NOT NULL,
            label TEXT NOT NULL, risk TEXT NOT NULL, probability REAL, ml_label TEXT, indicators TEXT)""")
        yield con
        con.commit()
    finally:
        con.close()


def add(result: dict) -> int:
    cats = sorted({i["category"] for i in result.get("indicators", []) if i["severity"] != "info"})
    with _conn() as con:
        cur = con.execute(
            "INSERT INTO detections (ts, kind, content, label, risk, probability, ml_label, indicators) VALUES (?,?,?,?,?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), result["kind"], redact(result["input"], result["kind"]),
             result["label"], result["risk"], float(result["ml_probability"]), result["ml_label"], json.dumps(cats)))
        return cur.lastrowid


def all_rows() -> pd.DataFrame:
    with _conn() as con:
        df = pd.read_sql_query("SELECT * FROM detections ORDER BY id DESC", con)
    if not df.empty:
        df["ts"] = pd.to_datetime(df["ts"])
    return df


def clear() -> None:
    with _conn() as con:
        con.execute("DELETE FROM detections")
        con.execute("DELETE FROM sqlite_sequence WHERE name='detections'")


def stats() -> dict:
    df = all_rows()
    s = {"total": len(df), "text": int((df.kind == "text").sum()) if len(df) else 0, "url": int((df.kind == "url").sum()) if len(df) else 0}
    for lab in C.LABELS:
        s[lab] = int((df.label == lab).sum()) if len(df) else 0
    return s
