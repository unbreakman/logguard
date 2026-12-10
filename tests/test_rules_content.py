import pandas as pd
import pytest

from logguard.detectors.rules import RULE_COLUMNS, add_content_rules, rule_crlf, rule_scan
from logguard.features.content import add_content_features


def run(urls):
    return add_content_rules(add_content_features(pd.DataFrame({"url": urls})))


@pytest.mark.parametrize(
    "url",
    [
        "/tienda1.Bak",
        "/~",
        "/tienda1/imagenes/nuestratierra.jpg/.inc",
        "/tienda1/imagenes/1.gif/4861362529278789730.OLD",
        "/iisadmpwd/aexp4.htr",
        "/iissamples/ExAir/About.asp",
        "/samples/htmlsamp/htmlsamp.htm",
    ],
)
def test_scan_rule_fires(url):
    assert rule_scan(url)


@pytest.mark.parametrize(
    "url",
    [
        "/",
        "/login.php",
        "/index.php?id=1",
        "/vulnerabilities/brute/?username=a&password=b",
        "/tienda1/publico/anadir.jsp?id=1&nombre=Vino+Rioja",
        "/tienda1/imagenes/nuestratierra.jpg",
    ],
)
def test_scan_rule_quiet_on_normal_urls(url):
    assert not rule_scan(url)


def test_crlf_rule():
    assert rule_crlf("/a.jsp?id=1%0d%0aSet-cookie:%20x=1")
    assert rule_crlf("/a.jsp?id=1Set-cookie:%20Tamper=1")
    assert not rule_crlf("/a.jsp?id=1")


def test_add_content_rules_flags_each_attack_type():
    out = run(
        [
            "/index.php?id=1",
            "/item.php?id=1%27%20OR%201%3D1--",
            "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "/download?file=../../etc/passwd",
            "/tienda1.Bak",
            "/a.jsp?id=1%0d%0aSet-cookie:%20x",
        ]
    )
    assert out["alert_content"].tolist() == [False, True, True, True, True, True]
    assert out.loc[1, "rule_sqli"]
    assert out.loc[2, "rule_xss"]
    assert out.loc[3, "rule_traversal"]
    assert out.loc[4, "rule_scan"]
    assert out.loc[5, "rule_crlf"]
    assert all(col in out.columns for col in RULE_COLUMNS)


def test_requires_content_features():
    with pytest.raises(KeyError):
        add_content_rules(pd.DataFrame({"url": ["/"]}))
