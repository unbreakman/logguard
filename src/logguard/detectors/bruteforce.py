"""Aturan brute force login (baseline Tahap 6).

Memakai fitur perilaku per IP dalam jendela 60 detik:
- `login_count_win`: jumlah request ke halaman login
- `login_ratio_win`: porsi request ke halaman login dari semua request IP itu

Aturan menyala bila jumlah login >= threshold DAN rasio login >= min_ratio. Hanya bermakna
untuk data dengan IP nyata/sintetis (lab dan sintetis), bukan CSIC.
"""

from __future__ import annotations

import pandas as pd

DEFAULT_THRESHOLD = 5
DEFAULT_MIN_RATIO = 0.9


def add_bruteforce_rule(
    frame: pd.DataFrame,
    threshold: int = DEFAULT_THRESHOLD,
    min_ratio: float = DEFAULT_MIN_RATIO,
) -> pd.DataFrame:
    """Tambahkan kolom boolean `rule_bruteforce`."""
    needed = ["login_count_win", "login_ratio_win"]
    missing = [c for c in needed if c not in frame.columns]
    if missing:
        raise KeyError(f"jalankan add_behavior_features dulu, kolom hilang: {missing}")
    out = frame.copy()
    out["rule_bruteforce"] = (out["login_count_win"] >= threshold) & (
        out["login_ratio_win"] >= min_ratio
    )
    return out
