"""Gabungkan semua sumber data berlabel, bersihkan, lalu simpan ke data/processed/."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from logguard.parser.clean import clean
from logguard.parser.labeled import load_labeled

SOURCES = [
    ("data/raw/lab_access.log", "data/raw/lab_labels.csv", "lab"),
    ("data/raw/csic_access.log", "data/raw/csic_labels.csv", "csic"),
    ("data/raw/bf_access.log", "data/raw/bf_labels.csv", "synthetic"),
]
RAW_OUTPUT = Path("data/processed/dataset_raw.parquet")
OUTPUT = Path("data/processed/dataset.parquet")


def main():
    parts = []
    for log_path, labels_path, source in SOURCES:
        part = load_labeled(log_path, labels_path, source)
        inconsistent = int((~part["consistent"]).sum())
        print(f"{source}: {len(part)} baris, tidak konsisten: {inconsistent}")
        parts.append(part)

    raw = pd.concat(parts, ignore_index=True)
    RAW_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    raw.to_parquet(RAW_OUTPUT, index=False)

    dataset, report = clean(raw)
    dataset.to_parquet(OUTPUT, index=False)
    print(f"Dibuang: {report.dropped_missing} cacat, {report.dropped_inconsistent} tidak konsisten")
    print(f"Duplikat persis dipertahankan: {report.duplicates_kept}")
    print(f"Bersih: {report.rows_out} baris ditulis ke {OUTPUT}")
    print(dataset.groupby(["source", "label"]).size())


if __name__ == "__main__":
    main()
