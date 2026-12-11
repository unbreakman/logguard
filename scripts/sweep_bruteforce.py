"""Cari kombinasi ambang aturan brute force dari data lab + sintetis.

Jalankan dari root proyek (setelah build_features.py):
    $env:PYTHONPATH = "src"
    python scripts\\sweep_bruteforce.py
"""

from pathlib import Path

import pandas as pd

from logguard.detectors.bruteforce import add_bruteforce_rule

SRC = Path("data/processed/features.parquet")
# (ambang jumlah login, rasio login minimum)
COMBOS = [
    (10, 0.0),
    (8, 0.0),
    (5, 0.8),
    (5, 0.9),
    (4, 0.9),
    (3, 0.9),
    (3, 0.95),
    (5, 0.95),
]


def main() -> None:
    df = pd.read_parquet(SRC)
    df = df[df["source"].isin(["lab", "synthetic"])].reset_index(drop=True)
    truth = df["label"] == "brute_force"
    attacker_ip = truth.groupby(df["ip"]).any()

    rows = []
    for t, ratio in COMBOS:
        pred = add_bruteforce_rule(df, t, ratio)["rule_bruteforce"]
        tp = int((truth & pred).sum())
        fp = int((~truth & pred).sum())
        fn = int((truth & ~pred).sum())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        ip_alert = pred.groupby(df["ip"]).any()
        rows.append(
            {
                "ambang": t,
                "min_rasio": ratio,
                "precision": round(precision, 3),
                "recall": round(recall, 3),
                "f1": round(f1, 3),
                "fp_baris": fp,
                "ip_penyerang_terdeteksi_%": round(100 * ip_alert[attacker_ip].mean(), 1),
                "ip_normal_ditandai_%": round(100 * ip_alert[~attacker_ip].mean(), 1),
            }
        )
    print(f"Baris: {len(df)}  | brute force: {int(truth.sum())}")
    print(f"IP penyerang: {int(attacker_ip.sum())}  | IP normal: {int((~attacker_ip).sum())}")
    print(pd.DataFrame(rows).to_string(index=False))


if __name__ == "__main__":
    main()
