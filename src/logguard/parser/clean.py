"""Pembersihan tabel log berlabel: validasi, urutkan menurut waktu, beri id unik."""

from __future__ import annotations

from dataclasses import dataclass

import pandas as pd

REQUIRED = ["method", "url", "protocol"]
DUPLICATE_KEY = [
    "ip",
    "timestamp",
    "method",
    "url",
    "protocol",
    "status",
    "size",
    "referer",
    "user_agent",
    "source",
    "label",
]


@dataclass(frozen=True)
class CleanReport:
    rows_in: int
    dropped_missing: int
    dropped_inconsistent: int
    duplicates_kept: int
    rows_out: int


def clean(frame: pd.DataFrame) -> tuple[pd.DataFrame, CleanReport]:
    """Bersihkan tabel gabungan hasil load_labeled.

    - Buang baris yang request-nya cacat (method/url/protocol kosong).
    - Buang baris yang tidak konsisten dengan file label.
    - Duplikat persis DIPERTAHANKAN dan hanya dihitung: request kembar dalam satu detik
      itu sah, dan justru sinyal untuk laju request (mis. brute force).
    - Urutkan menurut waktu dan beri `id` unik (`line` hanya unik per sumber).
    - Tambah `is_attack` (True untuk semua label selain "normal").
    """
    result = frame.dropna(subset=REQUIRED)
    dropped_missing = len(frame) - len(result)
    result = result[result["consistent"].astype(bool)]
    dropped_inconsistent = len(frame) - dropped_missing - len(result)
    result = result.drop(columns=["consistent"])
    duplicates = int(result.duplicated(subset=DUPLICATE_KEY).sum())

    result = result.sort_values("timestamp", kind="stable").reset_index(drop=True)
    result.insert(0, "id", result.index)
    result["is_attack"] = result["label"] != "normal"
    report = CleanReport(len(frame), dropped_missing, dropped_inconsistent, duplicates, len(result))
    return result, report
