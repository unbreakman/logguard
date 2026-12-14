"""Latih dan evaluasi model jalur isi request (CSIC), dibandingkan dengan baseline aturan.

Jalankan dari root proyek (setelah build_features.py):
    $env:PYTHONPATH = "src"
    python scripts\\train_content.py

Model:
- Isolation Forest: dilatih HANYA dari baris normal data latih (deteksi anomali murni).
  Ambang dipilih agar sekitar 1% baris normal latih ditandai.
- Random Forest: supervised, dilatih dari data latih berlabel (pembanding).
Masing-masing dicoba dengan empat kumpulan fitur: semua fitur isi, tanpa fitur "mirip aturan"
(sql_hits, xss_hits, traversal_hits), "agnostik v1" (tanpa url_len/path_len/digit_ratio), dan
"agnostik v2" yang menilai isi nilai parameter dan tidak memakai n_params maupun special_ratio
(keduanya membuat model menganggap "ada query string" sebagai serangan).

Tabel kedua menyapu ambang probabilitas Random Forest (fitur agnostik v2) dan membandingkannya
dengan hybrid (aturan ATAU Random Forest). FP_lab_% = persen request normal lab yang salah
ditandai; ambang sebaiknya dipilih dari kolom ini (bukan dari label data uji).
"""

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from logguard.detectors.rules import add_content_rules
from logguard.detectors.splits import SEED, split_content
from logguard.features.content import FEATURE_COLUMNS

SRC = Path("data/processed/features.parquet")
RULE_LIKE = ["sql_hits", "xss_hits", "traversal_hits"]
NO_RULE_FEATURES = [c for c in FEATURE_COLUMNS if c not in RULE_LIKE]
# fitur yang tidak bergantung pada nama path/aplikasi tertentu
AGNOSTIC_V1 = ["special_ratio", "n_percent", "n_params", *RULE_LIKE]
# fitur yang menilai isi nilai parameter, bukan keberadaan parameter
AGNOSTIC = ["value_special_ratio", "max_value_len", "n_percent", *RULE_LIKE]
THRESHOLDS = [0.5, 0.6, 0.7, 0.8, 0.9]


def prf(truth: pd.Series, pred: np.ndarray) -> dict[str, float]:
    truth = truth.to_numpy().astype(bool)
    pred = np.asarray(pred).astype(bool)
    tp = int((truth & pred).sum())
    fp = int((~truth & pred).sum())
    fn = int((truth & ~pred).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1}


def isolation_forest(train: pd.DataFrame, cols: list[str]):
    normal = train.loc[~train["is_attack"].astype(bool), cols]
    model = IsolationForest(n_estimators=200, random_state=SEED, n_jobs=-1).fit(normal)
    threshold = np.quantile(-model.score_samples(normal), 0.99)
    return lambda frame: -model.score_samples(frame[cols]) > threshold


def fit_forest(train: pd.DataFrame, cols: list[str]) -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=200,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=SEED,
        n_jobs=-1,
    ).fit(train[cols], train["is_attack"].astype(bool))


def random_forest(train: pd.DataFrame, cols: list[str]):
    model = fit_forest(train, cols)
    return lambda frame: model.predict(frame[cols]), model


def threshold_table(train: pd.DataFrame, test: pd.DataFrame, lab: pd.DataFrame) -> pd.DataFrame:
    """Sapu ambang probabilitas Random Forest (fitur agnostik v2) dan bandingkan dengan hybrid."""
    model = fit_forest(train, AGNOSTIC)
    p_test = model.predict_proba(test[AGNOSTIC])[:, 1]
    p_lab = model.predict_proba(lab[AGNOSTIC])[:, 1]
    rule_test = test["alert_content"].to_numpy()
    rule_lab = lab["alert_content"].to_numpy()
    rows = []
    for t in THRESHOLDS:
        rf = prf(test["is_attack"], p_test >= t)
        hybrid = prf(test["is_attack"], (p_test >= t) | rule_test)
        rows.append(
            {
                "ambang": t,
                "rf_prec": rf["precision"],
                "rf_rec": rf["recall"],
                "rf_f1": rf["f1"],
                "rf_FP_lab_%": 100 * (p_lab >= t).mean(),
                "hyb_prec": hybrid["precision"],
                "hyb_rec": hybrid["recall"],
                "hyb_f1": hybrid["f1"],
                "hyb_FP_lab_%": 100 * ((p_lab >= t) | rule_lab).mean(),
            }
        )
    return pd.DataFrame(rows)


def main() -> None:
    df = add_content_rules(pd.read_parquet(SRC))
    train, test = split_content(df)
    lab = df[df["source"] == "lab"]  # semua normal, domain URL berbeda dari CSIC
    truth = test["is_attack"]

    rows = [
        {
            "model": "Aturan (baseline)",
            "fitur": "-",
            **prf(truth, test["alert_content"]),
            "FP_lab_%": 100 * lab["alert_content"].mean(),
        }
    ]
    forest_model = None
    feature_sets = (
        ("semua", FEATURE_COLUMNS),
        ("tanpa sql/xss/trav", NO_RULE_FEATURES),
        ("agnostik v1", AGNOSTIC_V1),
        ("agnostik v2", AGNOSTIC),
    )
    for fname, cols in feature_sets:
        predict = isolation_forest(train, cols)
        rows.append(
            {
                "model": "Isolation Forest",
                "fitur": fname,
                **prf(truth, predict(test)),
                "FP_lab_%": 100 * predict(lab).mean(),
            }
        )
        predict, model = random_forest(train, cols)
        if fname == "semua":
            forest_model = (model, cols)
        rows.append(
            {
                "model": "Random Forest",
                "fitur": fname,
                **prf(truth, predict(test)),
                "FP_lab_%": 100 * predict(lab).mean(),
            }
        )

    table = pd.DataFrame(rows)
    print(f"Latih: {len(train)} baris | Uji: {len(test)} baris | Lab normal: {len(lab)} baris")
    print(table.round(3).to_string(index=False))

    print("\nSapu ambang Random Forest (agnostik v2) dan hybrid (aturan ATAU RF):")
    print(threshold_table(train, test, lab).round(3).to_string(index=False))

    model, cols = forest_model
    importance = pd.Series(model.feature_importances_, index=cols).sort_values(ascending=False)
    print("\nPentingnya fitur (Random Forest, semua fitur):")
    print(importance.round(3).to_string())


if __name__ == "__main__":
    main()
