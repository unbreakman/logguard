"""Agregasi alarm per IP untuk jalur perilaku: IP dianggap penyerang bila punya >= K baris bertanda.

Jalankan dari root proyek:
    $env:PYTHONPATH = "src"
    python scripts\\aggregate_behavior.py
"""

import numpy as np
import pandas as pd
from train_behavior import NO_LOGIN, SRC, isolation
from train_content import fit_forest

from logguard.detectors.splits import split_behavior
from logguard.features.behavior import BEHAVIOR_COLUMNS

KS = (1, 3, 5, 10, 20)


def main() -> None:
    df = pd.read_parquet(SRC)
    train, test = split_behavior(df)
    attacker = test["is_attack"].astype(bool).groupby(test["ip"]).any()
    print(f"IP uji: {len(attacker)} (penyerang {int(attacker.sum())})")

    preds = {
        "Random Forest semua": fit_forest(train, BEHAVIOR_COLUMNS).predict(test[BEHAVIOR_COLUMNS]),
        "Random Forest tanpa login": fit_forest(train, NO_LOGIN).predict(test[NO_LOGIN]),
        "Isolation Forest q=0.99": isolation(train, BEHAVIOR_COLUMNS, 0.99)(test),
    }
    rows = []
    for name, pred in preds.items():
        flagged = pd.Series(np.asarray(pred).astype(bool), index=test.index)
        counts = flagged.groupby(test["ip"]).sum()
        for k in KS:
            hit = counts >= k
            rows.append(
                {
                    "model": name,
                    "min_baris_alarm": k,
                    "ip_penyerang_%": 100 * hit[attacker].mean(),
                    "ip_normal_ditandai_%": 100 * hit[~attacker].mean(),
                }
            )
    print(pd.DataFrame(rows).round(1).to_string(index=False))


if __name__ == "__main__":
    main()
