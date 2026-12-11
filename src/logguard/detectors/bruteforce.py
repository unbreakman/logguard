"""Aturan brute force login (baseline Tahap 6).

Memakai fitur perilaku `login_count_win` (jumlah request ke halaman login oleh IP yang sama
dalam jendela 60 detik). Hanya bermakna untuk data dengan IP nyata/sintetis (lab dan
sintetis), bukan CSIC.
"""

from __future__ import annotations

import pandas as pd

DEFAULT_THRESHOLD = 10


def add_bruteforce_rule(frame: pd.DataFrame, threshold: int = DEFAULT_THRESHOLD) -> pd.DataFrame:
    """Tambahkan kolom boolean `rule_bruteforce`: login_count_win >= threshold."""
    if "login_count_win" not in frame.columns:
        raise KeyError("jalankan add_behavior_features dulu, kolom login_count_win hilang")
    out = frame.copy()
    out["rule_bruteforce"] = out["login_count_win"] >= threshold
    return out
