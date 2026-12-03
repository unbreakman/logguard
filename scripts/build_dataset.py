"""Gabungkan semua sumber data berlabel menjadi satu tabel di data/processed/."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from logguard.parser.labeled import load_labeled

SOURCES = [
    ("data/raw/lab_access.log", "data/raw/lab_labels.csv", "lab"),
    ("data/raw/csic_access.log", "data/raw/csic_labels.csv", "csic"),
    ("data/raw/bf_access.log", "data/raw/bf_labels.csv", "synthetic"),
]
OUTPUT = Path("data/processed/dataset_raw.parquet")


def main():
    parts = []
    for log_path, labels_path, source in SOURCES:
        part = load_labeled(log_path, labels_path, source)
        inconsistent = int((~part["consistent"]).sum())
        print(f"{source}: {len(part)} baris, tidak konsisten: {inconsistent}")
        parts.append(part)

    dataset = pd.concat(parts, ignore_index=True)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_parquet(OUTPUT, index=False)
    print(f"Total {len(dataset)} baris ditulis ke {OUTPUT}")
    print(dataset.groupby(["source", "label"]).size())


if __name__ == "__main__":
    main()
