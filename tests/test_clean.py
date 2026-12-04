import pandas as pd

from logguard.parser.clean import clean


def row(**overrides):
    base = {
        "line": 1,
        "ip": "1.1.1.1",
        "timestamp": pd.Timestamp("2026-11-01T00:00:10Z"),
        "method": "GET",
        "url": "/a",
        "protocol": "HTTP/1.1",
        "status": 200,
        "size": 10,
        "referer": "-",
        "user_agent": "ua",
        "label": "normal",
        "source": "lab",
        "consistent": True,
    }
    return {**base, **overrides}


def test_clean_drops_malformed_and_inconsistent_rows():
    frame = pd.DataFrame([row(), row(line=2, url=None), row(line=3, consistent=False)])
    cleaned, report = clean(frame)
    assert len(cleaned) == 1
    assert report.dropped_missing == 1
    assert report.dropped_inconsistent == 1
    assert "consistent" not in cleaned.columns


def test_clean_keeps_exact_duplicates_but_counts_them():
    frame = pd.DataFrame([row(line=1), row(line=2)])
    cleaned, report = clean(frame)
    assert len(cleaned) == 2
    assert report.duplicates_kept == 1


def test_clean_sorts_by_time_and_adds_id_and_is_attack():
    late = pd.Timestamp("2026-11-02T00:00:00Z")
    frame = pd.DataFrame([row(line=1, timestamp=late, label="brute_force"), row(line=2)])
    cleaned, _ = clean(frame)
    assert cleaned["id"].tolist() == [0, 1]
    assert cleaned["line"].tolist() == [2, 1]
    assert cleaned["is_attack"].tolist() == [False, True]
