"""Hybrid jalur isi request: aturan ATAU Isolation Forest (fitur agnostik v2).

Jalankan dari root proyek:
    $env:PYTHONPATH = "src"
    python scripts\\hybrid_content.py

Isolation Forest dilatih hanya dari request normal data latih. Hybrid menandai request bila
aturan menyala atau Isolation Forest menganggapnya anomali. FP_lab_% = persen request normal
lab yang salah ditandai.
"""

from pathlib import Path

import pandas as pd
from train_content import AGNOSTIC, isolation_forest, prf

from logguard.detectors.rules import add_content_rules
from logguard.detectors.splits import split_content

SRC = Path("data/processed/features.parquet")


def main() -> None:
    df = add_content_rules(pd.read_parquet(SRC))
    train, test = split_content(df)
    lab = df[df["source"] == "lab"]
    truth = test["is_attack"]

    predict = isolation_forest(train, AGNOSTIC)
    iso_test, iso_lab = predict(test), predict(lab)
    rule_test = test["alert_content"].to_numpy()
    rule_lab = lab["alert_content"].to_numpy()

    rows = [
        {"model": "Aturan", **prf(truth, rule_test), "FP_lab_%": 100 * rule_lab.mean()},
        {"model": "Isolation Forest v2", **prf(truth, iso_test), "FP_lab_%": 100 * iso_lab.mean()},
        {
            "model": "Hybrid: aturan ATAU IF",
            **prf(truth, rule_test | iso_test),
            "FP_lab_%": 100 * (rule_lab | iso_lab).mean(),
        },
    ]
    print(f"Uji: {len(test)} baris | Lab normal: {len(lab)} baris")
    print(pd.DataFrame(rows).round(3).to_string(index=False))


if __name__ == "__main__":
    main()
