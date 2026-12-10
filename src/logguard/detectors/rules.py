"""Detektor rule-based untuk serangan pada isi request (baseline Tahap 6).

Aturan SQLi, XSS, dan traversal memakai kolom fitur dari `features.content`
(`sql_hits`, `xss_hits`, `traversal_hits`). Aturan scanning dan CRLF dihitung di sini.
Setiap aturan menghasilkan satu kolom boolean `rule_*`; `alert_content` bernilai True
bila salah satu aturan menyala.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

import pandas as pd

# File cadangan/sisa dan ekstensi sensitif yang diminta oleh pemindai.
_SCAN_EXT = re.compile(
    r"\.(?:bak|old|orig|save|swp|tmp|inc|htr|ida|idq|printer|cfg|conf|ini|sql|log)(?:$|[/?])"
    r"|~$|~/",
    re.IGNORECASE,
)
# Path bawaan server/aplikasi yang biasa dicari pemindai.
_SCAN_PATH = re.compile(
    r"^/(?:iisadmpwd|iissamples|iishelp|samples|scripts|cgi-bin|cgi-win|msadc|_vti_\w+"
    r"|admin|manager|phpmyadmin|\.git|\.env|wp-\w+)(?:/|$)",
    re.IGNORECASE,
)
# Injeksi header / CRLF.
_CRLF = re.compile(r"%0d%0a|\r\n|set-cookie", re.IGNORECASE)

RULE_COLUMNS = ["rule_sqli", "rule_xss", "rule_traversal", "rule_scan", "rule_crlf"]
REQUIRED_FEATURES = ["sql_hits", "xss_hits", "traversal_hits"]


def rule_scan(url: str) -> bool:
    """True bila path meminta file cadangan/sensitif atau path bawaan server."""
    path = url.partition("?")[0]
    return bool(_SCAN_EXT.search(path) or _SCAN_PATH.search(path))


def rule_crlf(url: str) -> bool:
    """True bila URL (setelah decode dua kali) memuat CRLF atau header Set-Cookie."""
    return bool(_CRLF.search(unquote(unquote(url))))


def add_content_rules(frame: pd.DataFrame) -> pd.DataFrame:
    """Tambahkan kolom `rule_*` dan `alert_content`. Frame harus sudah punya fitur isi."""
    missing = [c for c in REQUIRED_FEATURES if c not in frame.columns]
    if missing:
        raise KeyError(f"jalankan add_content_features dulu, kolom hilang: {missing}")

    out = frame.copy()
    out["rule_sqli"] = out["sql_hits"] > 0
    out["rule_xss"] = out["xss_hits"] > 0
    out["rule_traversal"] = out["traversal_hits"] > 0

    unique_urls = out["url"].unique()
    scan = {u: rule_scan(u) for u in unique_urls}
    crlf = {u: rule_crlf(u) for u in unique_urls}
    out["rule_scan"] = out["url"].map(scan)
    out["rule_crlf"] = out["url"].map(crlf)

    out["alert_content"] = out[RULE_COLUMNS].any(axis=1)
    return out
