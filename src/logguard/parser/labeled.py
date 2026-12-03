"""Gabungkan log Nginx yang sudah diparse dengan file labelnya."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from logguard.parser.nginx import read_log

LABEL_DTYPES = {"ip": str, "method": str, "path": str}
EXPECTED = {"ip": "exp_ip", "method": "exp_method", "path": "exp_url", "status": "exp_status"}
KEEP = [*EXPECTED.values(), "label"]


def load_labeled(log_path: str | Path, labels_path: str | Path, source: str) -> pd.DataFrame:
    """Baca log dan label, gabungkan, dan tandai baris yang tidak konsisten.

    Kalau file label punya kolom `line`, penggabungan lewat nomor baris log.
    Kalau tidak (log lab), penggabungan lewat urutan baris (harus 1:1).
    Kolom `consistent` bernilai False kalau ip/method/url/status di log berbeda
    dengan yang dicatat di file label.
    """
    frame, bad_lines = read_log(log_path)
    if bad_lines:
        raise ValueError(f"{len(bad_lines)} baris gagal diparse di {log_path}")
    labels = pd.read_csv(labels_path, dtype=LABEL_DTYPES, keep_default_na=False)
    expected = labels.rename(columns=EXPECTED)

    if "line" in expected.columns:
        merged = frame.merge(expected[["line", *KEEP]], on="line", how="left")
    else:
        if len(expected) != len(frame):
            raise ValueError(f"Jumlah baris beda: log {len(frame)}, label {len(expected)}")
        merged = pd.concat(
            [frame.reset_index(drop=True), expected[KEEP].reset_index(drop=True)], axis=1
        )

    if merged["label"].isna().any():
        raise ValueError(f"Ada baris log tanpa label di {log_path}")
    merged["consistent"] = (
        (merged["ip"] == merged["exp_ip"])
        & (merged["method"] == merged["exp_method"])
        & (merged["url"] == merged["exp_url"])
        & (merged["status"] == merged["exp_status"])
    )
    merged["source"] = source
    return merged.drop(columns=list(EXPECTED.values()))
