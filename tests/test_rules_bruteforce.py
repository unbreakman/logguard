import pandas as pd
import pytest

from logguard.detectors.bruteforce import DEFAULT_THRESHOLD, add_bruteforce_rule


def make(counts, ratios=None):
    ratios = ratios if ratios is not None else [1.0] * len(counts)
    return pd.DataFrame({"login_count_win": counts, "login_ratio_win": ratios})


def test_rule_fires_at_threshold():
    out = add_bruteforce_rule(make([0, 5, 10, 50]), threshold=10)
    assert out["rule_bruteforce"].tolist() == [False, False, True, True]


def test_default_threshold_is_used():
    out = add_bruteforce_rule(make([DEFAULT_THRESHOLD - 1, DEFAULT_THRESHOLD]))
    assert out["rule_bruteforce"].tolist() == [False, True]


def test_min_ratio_filters_mixed_traffic():
    frame = make([6, 6, 6], [1.0, 0.9, 0.2])
    out = add_bruteforce_rule(frame, threshold=5, min_ratio=0.9)
    assert out["rule_bruteforce"].tolist() == [True, True, False]


def test_requires_behavior_features():
    with pytest.raises(KeyError):
        add_bruteforce_rule(pd.DataFrame({"url": ["/login.php"]}))
