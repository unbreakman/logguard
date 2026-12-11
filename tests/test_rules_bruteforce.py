import pandas as pd
import pytest

from logguard.detectors.bruteforce import DEFAULT_THRESHOLD, add_bruteforce_rule


def test_rule_fires_at_threshold():
    frame = pd.DataFrame({"login_count_win": [0, 5, 10, 50]})
    out = add_bruteforce_rule(frame, threshold=10)
    assert out["rule_bruteforce"].tolist() == [False, False, True, True]


def test_default_threshold_is_used():
    frame = pd.DataFrame({"login_count_win": [DEFAULT_THRESHOLD - 1, DEFAULT_THRESHOLD]})
    out = add_bruteforce_rule(frame)
    assert out["rule_bruteforce"].tolist() == [False, True]


def test_requires_behavior_features():
    with pytest.raises(KeyError):
        add_bruteforce_rule(pd.DataFrame({"url": ["/login.php"]}))
