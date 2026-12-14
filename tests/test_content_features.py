import pandas as pd

from logguard.features.content import FEATURE_COLUMNS, add_content_features, content_features


def test_plain_url_has_no_attack_hits():
    f = content_features("/index.php?id=1")
    assert f["n_params"] == 1
    assert f["sql_hits"] == 0
    assert f["xss_hits"] == 0
    assert f["traversal_hits"] == 0


def test_root_url():
    f = content_features("/")
    assert f["url_len"] == 1
    assert f["n_params"] == 0
    assert f["special_ratio"] == 0.0


def test_sql_injection_is_detected_after_decoding():
    f = content_features("/item.php?id=1%27%20OR%201%3D1--")
    assert f["sql_hits"] >= 1
    assert f["special_ratio"] > 0.15


def test_xss_is_detected_after_decoding():
    f = content_features("/s?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert f["xss_hits"] >= 2


def test_path_traversal_is_detected():
    f = content_features("/download?file=../../etc/passwd")
    assert f["traversal_hits"] >= 2


def test_benign_parameters_have_no_special_values():
    f = content_features("/vulnerabilities/sqli/?id=3&Submit=Submit")
    assert f["max_value_len"] == 6
    assert f["value_special_ratio"] == 0.0


def test_plus_is_a_space_not_a_special_character():
    f = content_features("/a?n=Vino+Rioja")
    assert f["value_special_ratio"] == 0.0


def test_no_query_means_zero_value_features():
    f = content_features("/a")
    assert f["max_value_len"] == 0
    assert f["value_special_ratio"] == 0.0


def test_attack_values_are_mostly_special():
    sqli = content_features("/item.php?id=1%27%20OR%201%3D1--")
    xss = content_features("/s?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert sqli["value_special_ratio"] > 0.1
    assert xss["value_special_ratio"] > 0.2


def test_add_content_features_keeps_rows_and_adds_columns():
    frame = pd.DataFrame({"url": ["/a?x=1", "/a?x=1", "/b"]})
    out = add_content_features(frame)
    assert len(out) == 3
    assert all(col in out.columns for col in FEATURE_COLUMNS)
    assert out.loc[0, "url_len"] == out.loc[1, "url_len"] == 6
