"""Lihat URL lab normal mana yang dinilai serangan oleh Random Forest (fitur agnostik).

Jalankan dari root proyek:
    $env:PYTHONPATH = "src"
    python scripts\\inspect_lab_fp.py
"""

from pathlib import Path

import pandas as pd
from train_content import AGNOSTIC, fit_forest

from logguard.detectors.rules import add_content_rules
from logguard.detectors.splits import split_content

SRC = Path("data/processed/features.parquet")


def main() -> None:
    df = add_content_rules(pd.read_parquet(SRC))
    train, _ = split_content(df)
    lab = df[df["source"] == "lab"].copy()
    lab["p"] = fit_forest(train, AGNOSTIC).predict_proba(lab[AGNOSTIC])[:, 1]

    flagged = lab[lab["p"] >= 0.5]
    share = 100 * len(flagged) / len(lab)
    print(f"{len(flagged)} dari {len(lab)} baris lab ditandai ({share:.1f}%)")
    summary = (
        flagged.groupby("url")
        .agg(
            n=("p", "size"),
            p_rata2=("p", "mean"),
            special_ratio=("special_ratio", "first"),
            n_params=("n_params", "first"),
        )
        .sort_values("n", ascending=False)
        .head(10)
    )
    summary.index = summary.index.str[:70]
    print(summary.round(3).to_string())


if __name__ == "__main__":
    main()
