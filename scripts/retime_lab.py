"""Tulis ulang stempel waktu log lab memakai waktu simulasi.

Log mentah (data/raw/access.log) dan labels.csv dicatat dengan waktu asli (hitungan
menit). Skrip ini mengganti stempel waktu tiap baris dengan START + sim_offset,
mengurutkan baris menurut waktu, lalu menulis lab_access.log dan lab_labels.csv
(dengan kolom `line`). File mentah tidak diubah.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

RAW_LOG = Path("data/raw/access.log")
RAW_LABELS = Path("data/raw/labels.csv")
OUT_LOG = Path("data/raw/lab_access.log")
OUT_LABELS = Path("data/raw/lab_labels.csv")
START = datetime(2026, 11, 1, tzinfo=timezone.utc)
TIME_FIELD = re.compile(r"\[[^\]]+\]")
COLUMNS = ["line", "timestamp_utc", "ip", "method", "path", "status", "label", "source", "session"]


def main():
    lines = RAW_LOG.read_text(encoding="utf-8").splitlines()
    dtypes = {"ip": str, "method": str, "path": str}
    labels = pd.read_csv(RAW_LABELS, dtype=dtypes, keep_default_na=False)
    if len(lines) != len(labels):
        raise SystemExit(f"Jumlah beda: log {len(lines)} baris, label {len(labels)} baris")
    for number, (line, ip) in enumerate(zip(lines, labels["ip"], strict=True), start=1):
        if not line.startswith(f"{ip} "):
            raise SystemExit(f"Baris {number}: urutan log dan label tidak cocok")

    labels = labels.sort_values("sim_offset", kind="stable")
    moments = [START + timedelta(seconds=seconds) for seconds in labels["sim_offset"]]
    new_lines = []
    for index, moment in zip(labels.index, moments, strict=True):
        when = moment.strftime("[%d/%b/%Y:%H:%M:%S +0000]")
        new_lines.append(TIME_FIELD.sub(when, lines[index], count=1))

    out = labels.drop(columns=["timestamp_utc", "sim_offset"]).reset_index(drop=True)
    out.insert(0, "line", range(1, len(out) + 1))
    out.insert(1, "timestamp_utc", [m.strftime("%Y-%m-%dT%H:%M:%S") for m in moments])
    out["source"] = "lab"
    out = out[COLUMNS]

    OUT_LOG.write_text("\n".join(new_lines) + "\n", encoding="utf-8", newline="\n")
    out.to_csv(OUT_LABELS, index=False)
    print(f"Ditulis: {len(out)} baris ke {OUT_LOG}")
    print(f"Rentang waktu: {moments[0]:%Y-%m-%d %H:%M} sampai {moments[-1]:%Y-%m-%d %H:%M} UTC")


if __name__ == "__main__":
    main()
