"""Ringkasan pembagian latih/uji (Tahap 7).

Jalankan dari root proyek (setelah build_features.py):
    $env:PYTHONPATH = "src"
    python scripts\\check_splits.py
"""

from pathlib import Path

import pandas as pd

from logguard.detectors.splits import split_behavior, split_content

SRC = Path("data/processed/features.parquet")


def describe(name: str, train: pd.DataFrame, test: pd.DataFrame, group_col: str) -> None:
    print(f"\n== {name} (kelompok: {group_col}) ==")
    for label, part in (("latih", train), ("uji", test)):
        print(
            f"  {label:5s}: {len(part):6d} baris | serangan {part['is_attack'].mean():.3f} "
            f"| {part[group_col].nunique():5d} {group_col} unik"
        )
    overlap = set(train[group_col]) & set(test[group_col])
    print(f"  {group_col} yang ada di latih DAN uji: {len(overlap)} (harus 0)")


def main() -> None:
    df = pd.read_parquet(SRC)
    c_train, c_test = split_content(df)
    describe("Jalur isi request (CSIC)", c_train, c_test, "url")
    b_train, b_test = split_behavior(df)
    describe("Jalur perilaku (lab + sintetis)", b_train, b_test, "ip")
    print("\nIP penyerang di data uji:", b_test.loc[b_test["is_attack"], "ip"].nunique())
    print("IP penyerang di data latih:", b_train.loc[b_train["is_attack"], "ip"].nunique())


if __name__ == "__main__":
    main()
