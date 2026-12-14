"""Latih dan evaluasi model jalur perilaku (lab + sintetis), dibandingkan dengan baseline aturan.

Jalankan dari root proyek (setelah build_features.py):
    $env:PYTHONPATH = "src"
    python scripts\\train_behavior.py

Data dibagi per IP (lihat detectors/splits.py), jadi semua request satu IP ada di satu sisi.
Model:
- Isolation Forest: dilatih HANYA dari baris normal data latih. Ambang = kuantil skor normal
  latih (0,99 atau 0,999).
- Random Forest: supervised, pembanding.
Tiap model dicoba dengan semua fitur perilaku dan "tanpa login" (tidak memakai login_count_win
dan login_ratio_win, jadi tidak bergantung pada nama halaman login DVWA).

Selain metrik per baris, dilaporkan metrik per IP: persen IP penyerang yang punya setidaknya
satu alarm, dan persen IP normal yang punya setidaknya satu alarm.
"""

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from train_content import fit_forest, prf

from logguard.detectors.bruteforce import add_bruteforce_rule
from logguard.detectors.splits import SEED, split_behavior
from logguard.features.behavior import BEHAVIOR_COLUMNS

SRC = Path("data/processed/features.parquet")
NO_LOGIN = [c for c in BEHAVIOR_COLUMNS if not c.startswith("login_")]
QUANTILES = (0.99, 0.999)


def isolation(train: pd.DataFrame, cols: list[str], quantile: float):
    normal = train.loc[~train["is_attack"].astype(bool), cols]
    model = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1).fit(normal)
    threshold = np.quantile(-model.score_samples(normal), quantile)
    return lambda frame: -model.score_samples(frame[cols]) > threshold


def ip_level(frame: pd.DataFrame, pred: np.ndarray) -> dict[str, float]:
    """Persen IP penyerang yang terdeteksi dan persen IP normal yang ditandai."""
    alert = pd.Series(np.asarray(pred).astype(bool), index=frame.index).groupby(frame["ip"]).any()
    attacker = frame["is_attack"].astype(bool).groupby(frame["ip"]).any()
    return {
        "ip_penyerang_%": 100 * alert[attacker].mean(),
        "ip_normal_ditandai_%": 100 * alert[~attacker].mean(),
    }


def row(name: str, features: str, test: pd.DataFrame, pred: np.ndarray) -> dict:
    return {
        "model": name,
        "fitur": features,
        **prf(test["is_attack"], pred),
        **ip_level(test, pred),
    }


def main() -> None:
    df = pd.read_parquet(SRC)
    train, test = split_behavior(df)
    attackers = test.loc[test["is_attack"], "ip"].nunique()
    print(f"Latih: {len(train)} baris | Uji: {len(test)} baris ({attackers} IP penyerang di uji)")

    rows = [row("Aturan (5, 0.9)", "-", test, add_bruteforce_rule(test, 5, 0.9)["rule_bruteforce"])]
    for fname, cols in (("semua", BEHAVIOR_COLUMNS), ("tanpa login", NO_LOGIN)):
        for q in QUANTILES:
            rows.append(
                row(f"Isolation Forest q={q}", fname, test, isolation(train, cols, q)(test))
            )
        forest = fit_forest(train, cols)
        rows.append(row("Random Forest", fname, test, forest.predict(test[cols])))
    print(pd.DataFrame(rows).round(3).to_string(index=False))


if __name__ == "__main__":
    main()
