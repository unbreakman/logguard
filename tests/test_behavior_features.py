import pandas as pd
import pytest

from logguard.features.behavior import FIRST_GAP, add_behavior_features


def make(rows):
    """rows: daftar (detik, ip, url)."""
    start = pd.Timestamp("2026-11-01", tz="UTC")
    return pd.DataFrame(
        {
            "timestamp": [start + pd.Timedelta(seconds=s) for s, _, _ in rows],
            "ip": [ip for _, ip, _ in rows],
            "url": [url for _, _, url in rows],
        }
    )


def test_counts_requests_in_window():
    out = add_behavior_features(make([(0, "a", "/x"), (10, "a", "/x"), (20, "a", "/x")]))
    assert out["req_count_win"].tolist() == [1, 2, 3]


def test_old_requests_leave_window():
    out = add_behavior_features(make([(0, "a", "/x"), (30, "a", "/x"), (100, "a", "/x")]))
    assert out["req_count_win"].tolist() == [1, 2, 1]


def test_ips_are_independent():
    out = add_behavior_features(make([(0, "a", "/x"), (1, "b", "/x"), (2, "a", "/x")]))
    assert out["req_count_win"].tolist() == [1, 1, 2]


def test_login_count_and_ratio():
    rows = [(0, "a", "/login.php"), (1, "a", "/index.php"), (2, "a", "/login.php?x=1")]
    out = add_behavior_features(make(rows))
    assert out["login_count_win"].tolist() == [1, 1, 2]
    assert out["login_ratio_win"].iloc[-1] == pytest.approx(2 / 3)


def test_unique_urls_uses_hash_map_correctly():
    rows = [(0, "a", "/x"), (1, "a", "/x"), (2, "a", "/y"), (200, "a", "/y")]
    out = add_behavior_features(make(rows))
    assert out["unique_urls_win"].tolist() == [1, 1, 2, 1]


def test_gap_to_previous_request():
    out = add_behavior_features(make([(0, "a", "/x"), (7, "a", "/x"), (8, "b", "/x")]))
    assert out["gap_prev_s"].tolist() == [FIRST_GAP, 7.0, FIRST_GAP]


def test_unsorted_frame_is_rejected():
    with pytest.raises(ValueError):
        add_behavior_features(make([(10, "a", "/x"), (0, "a", "/x")]))
