"""Pembagian data latih/uji yang tidak bocor (Tahap 7).

- Jalur isi request (CSIC): dikelompokkan per URL, jadi URL yang sama tidak pernah ada di
  data latih dan uji sekaligus.
- Jalur perilaku (lab + sintetis): dikelompokkan per IP, jadi semua request satu IP berada
  di satu sisi saja.

Kelompok dibagi terpisah untuk kelas serangan dan normal (stratifikasi per kelompok), dengan
seed tetap supaya hasilnya bisa diulang.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

TEST_SIZE = 0.3
SEED = 42


def _group_split(
    frame: pd.DataFrame, group_col: str, test_size: float, seed: int
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Bagi per kelompok. Kelompok dengan satu baris serangan dihitung kelompok serangan."""
    is_attack_group = frame.groupby(group_col)["is_attack"].any()
    rng = np.random.default_rng(seed)
    test_groups: set = set()
    for value in (False, True):
        groups = np.array(is_attack_group.index[is_attack_group == value])
        if len(groups) < 2:
            continue
        rng.shuffle(groups)
        n_test = max(1, round(len(groups) * test_size))
        test_groups.update(groups[:n_test].tolist())
    in_test = frame[group_col].isin(test_groups)
    return frame[~in_test].copy(), frame[in_test].copy()


def split_content(
    frame: pd.DataFrame, test_size: float = TEST_SIZE, seed: int = SEED
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Latih/uji untuk jalur isi request: hanya baris CSIC, dikelompokkan per URL."""
    csic = frame[frame["source"] == "csic"]
    return _group_split(csic, "url", test_size, seed)


def split_behavior(
    frame: pd.DataFrame, test_size: float = TEST_SIZE, seed: int = SEED
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Latih/uji untuk jalur perilaku: lab + sintetis, dikelompokkan per IP."""
    behavior = frame[frame["source"].isin(["lab", "synthetic"])]
    return _group_split(behavior, "ip", test_size, seed)
