"""Evaluasi aturan isi request pada data berlabel (baseline Tahap 6).

Jalankan dari root proyek (setelah build_features.py):
    $env:PYTHONPATH = "src"
    python scripts\\evaluate_rules.py
"""

from pathlib import Path

import pandas as pd

from logguard.detectors.rules import RULE_COLUMNS, add_content_rules

SRC = Path("data/processed/features.parquet")


def metrics(truth: pd.Series, pred: pd.Series) -> dict[str, float]:
    """Hitung TP, FP, FN, precision, recall, dan F1."""
    truth = truth.astype(bool)
    pred = pred.astype(bool)
    tp = int((truth & pred).sum())
    fp = int((~truth & pred).sum())
    fn = int((truth & ~pred).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}


def main() -> None:
    df = add_content_rules(pd.read_parquet(SRC))
    csic = df[df["source"] == "csic"]
    attack = csic["is_attack"].astype(bool)

    print("== CSIC: gabungan semua aturan isi ==")
    for name, value in metrics(attack, csic["alert_content"]).items():
        print(f"  {name:9s}: {value:.3f}" if isinstance(value, float) else f"  {name:9s}: {value}")

    print("\n== CSIC: tiap aturan sendiri-sendiri ==")
    rows = []
    for col in RULE_COLUMNS:
        m = metrics(attack, csic[col])
        rows.append(
            {
                "aturan": col,
                "tertangkap": m["tp"],
                "recall": round(m["recall"], 3),
                "false_positive": m["fp"],
            }
        )
    print(pd.DataFrame(rows).to_string(index=False))

    print("\n== Alert aturan isi pada sumber lain ==")
    print("(lab normal harus 0; brute force bukan target aturan isi)")
    other = df[df["source"] != "csic"]
    print(other.groupby(["source", "label"])["alert_content"].agg(["sum", "size"]).to_string())


if __name__ == "__main__":
    main()
