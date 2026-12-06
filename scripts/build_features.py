"""Bangun tabel fitur dari data/processed/dataset.parquet.

Jalankan dari root proyek:
    $env:PYTHONPATH = "src"
    python scripts\\build_features.py
"""

from pathlib import Path

import pandas as pd

from logguard.features.behavior import BEHAVIOR_COLUMNS, add_behavior_features
from logguard.features.content import FEATURE_COLUMNS, add_content_features

SRC = Path("data/processed/dataset.parquet")
OUT = Path("data/processed/features.parquet")


def main() -> None:
    frame = pd.read_parquet(SRC)
    out = add_behavior_features(add_content_features(frame))
    out.to_parquet(OUT, index=False)
    print(f"Fitur ditulis: {OUT} ({len(out)} baris, {out.shape[1]} kolom)")

    cols = FEATURE_COLUMNS + BEHAVIOR_COLUMNS
    print("\nNaN di kolom fitur:", int(out[cols].isna().sum().sum()))
    grouped = out.groupby(["source", "label"])
    print("\nMEDIAN per kelompok:")
    print(grouped[cols].median().round(3).T.to_string())
    print("\nPERSENTIL 95 fitur perilaku:")
    print(grouped[BEHAVIOR_COLUMNS].quantile(0.95).round(3).T.to_string())


if __name__ == "__main__":
    main()
