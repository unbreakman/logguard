"""Fitur dari isi request (URL).

Hanya memakai isi URL. IP dan User-Agent sengaja TIDAK dipakai (lihat docs/data-collection.md,
bagian bias).
"""

from __future__ import annotations

import re
from urllib.parse import unquote, unquote_plus

import pandas as pd

# Karakter "aman" di URL biasa. Selain ini dihitung sebagai karakter khusus.
_SAFE = re.compile(r"[A-Za-z0-9/._\-]")

_SQL = re.compile(
    r"\b(?:union|select|insert|drop|sleep|benchmark|information_schema)\b"
    r"|--|/\*|'\s*or\b|\bor\b\s+\d+=\d+",
    re.IGNORECASE,
)
_XSS = re.compile(
    r"<script|javascript:|onerror\s*=|onload\s*=|<img|<svg|alert\s*\(|document\.cookie",
    re.IGNORECASE,
)
_TRAVERSAL = re.compile(r"\.\./|\.\.\\|/etc/passwd|\\windows", re.IGNORECASE)

# Tanda baca yang wajar di dalam nilai parameter (selain huruf dan angka).
_VALUE_PUNCT = " _.-@/"

FEATURE_COLUMNS = [
    "url_len",
    "path_len",
    "n_params",
    "special_ratio",
    "digit_ratio",
    "n_percent",
    "sql_hits",
    "xss_hits",
    "traversal_hits",
    "max_value_len",
    "value_special_ratio",
]


def _decode(url: str) -> str:
    """Decode URL dua kali, supaya %2527 (double encoding) ikut terbaca."""
    return unquote(unquote(url))


def _value_stats(query: str) -> tuple[int, float]:
    """Panjang nilai parameter terpanjang dan rasio karakter aneh di dalam nilai parameter.

    Karakter penyusun URL (`?`, `&`, `=`) tidak dihitung, sehingga URL berparameter biasa
    tidak terlihat aneh. Nilai di-decode dulu (termasuk `+` dan double encoding).
    """
    if not query:
        return 0, 0.0
    values = [unquote(unquote_plus(pair.partition("=")[2])) for pair in query.split("&")]
    total = sum(len(v) for v in values)
    special = sum(1 for v in values for ch in v if not (ch.isalnum() or ch in _VALUE_PUNCT))
    return max(len(v) for v in values), (special / total if total else 0.0)


def content_features(url: str) -> dict[str, float]:
    """Hitung fitur isi untuk satu URL. Kompleksitas O(panjang URL)."""
    length = len(url)
    path, _, query = url.partition("?")
    decoded = _decode(url)
    special = length - len(_SAFE.findall(url))
    digits = sum(ch.isdigit() for ch in url)
    max_value_len, value_special_ratio = _value_stats(query)
    return {
        "url_len": length,
        "path_len": len(path),
        "n_params": 0 if not query else query.count("&") + 1,
        "special_ratio": special / length if length else 0.0,
        "digit_ratio": digits / length if length else 0.0,
        "n_percent": url.count("%"),
        "sql_hits": len(_SQL.findall(decoded)),
        "xss_hits": len(_XSS.findall(decoded)),
        "traversal_hits": len(_TRAVERSAL.findall(decoded)),
        "max_value_len": max_value_len,
        "value_special_ratio": value_special_ratio,
    }


def add_content_features(frame: pd.DataFrame) -> pd.DataFrame:
    """Tambahkan kolom fitur isi. Tiap URL unik dihitung sekali saja."""
    unique_urls = frame["url"].unique()
    table = pd.DataFrame(
        [content_features(u) for u in unique_urls],
        index=pd.Index(unique_urls, name="url"),
        columns=FEATURE_COLUMNS,
    )
    return frame.join(table, on="url")
