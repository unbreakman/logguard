import pandas as pd

from logguard.detectors.splits import split_behavior, split_content


def make_content():
    rows = []
    for i in range(200):
        attack = i % 3 == 0
        for _ in range(3):  # tiap URL muncul tiga kali
            rows.append({"source": "csic", "url": f"/u{i}", "ip": "x", "is_attack": attack})
    rows.append({"source": "lab", "url": "/lab", "ip": "y", "is_attack": False})
    return pd.DataFrame(rows)


def make_behavior():
    rows = []
    for i in range(40):
        rows += [{"source": "lab", "url": "/a", "ip": f"n{i}", "is_attack": False}] * 5
    for i in range(10):
        rows += [{"source": "synthetic", "url": "/l", "ip": f"a{i}", "is_attack": True}] * 5
    rows.append({"source": "csic", "url": "/c", "ip": "z", "is_attack": True})
    return pd.DataFrame(rows)


def test_content_split_has_no_url_overlap_and_only_csic():
    train, test = split_content(make_content())
    assert set(train["url"]).isdisjoint(set(test["url"]))
    assert set(train["source"]) == {"csic"} and set(test["source"]) == {"csic"}
    assert len(train) + len(test) == 600


def test_content_split_keeps_both_classes_on_both_sides():
    train, test = split_content(make_content())
    assert train["is_attack"].nunique() == 2
    assert test["is_attack"].nunique() == 2


def test_behavior_split_has_no_ip_overlap_and_excludes_csic():
    train, test = split_behavior(make_behavior())
    assert set(train["ip"]).isdisjoint(set(test["ip"]))
    assert "csic" not in set(train["source"]) | set(test["source"])
    assert len(train) + len(test) == 250


def test_behavior_split_keeps_attackers_on_both_sides():
    train, test = split_behavior(make_behavior())
    assert train["is_attack"].any() and test["is_attack"].any()
    assert (~train["is_attack"]).any() and (~test["is_attack"]).any()


def test_split_is_deterministic():
    a_train, _ = split_content(make_content())
    b_train, _ = split_content(make_content())
    assert a_train["url"].tolist() == b_train["url"].tolist()
