"""Alur deteksi lengkap: teks log Nginx -> parser -> fitur -> aturan -> daftar alert.

Fungsi `analyze_log_text` tidak menyentuh database; hasilnya (`AnalysisResult`) disimpan
oleh lapisan API/storage. Dengan begitu alur deteksi bisa diuji sendiri.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime

import pandas as pd

from logguard.detectors.bruteforce import add_bruteforce_rule
from logguard.detectors.rules import add_content_rules
from logguard.features.behavior import add_behavior_features
from logguard.features.content import add_content_features
from logguard.parser.nginx import parse_line

BRUTEFORCE_THRESHOLD = 5
BRUTEFORCE_MIN_RATIO = 0.9
# Satu serangan brute force menyalakan aturan di banyak baris berturut-turut. Alert baru untuk
# IP yang sama hanya dibuat bila sudah lewat sekian detik sejak alert brute force terakhirnya.
BRUTEFORCE_COOLDOWN_S = 300

# (kolom aturan, jenis alert, alasan yang bisa dibaca manusia)
CONTENT_RULES = [
    ("rule_sqli", "sqli", "Pola SQL injection pada URL"),
    ("rule_xss", "xss", "Pola XSS (script/event handler) pada URL"),
    ("rule_traversal", "traversal", "Pola path traversal (../) pada URL"),
    ("rule_scan", "scan", "Permintaan ke berkas cadangan/sensitif atau path bawaan server"),
    ("rule_crlf", "crlf", "Pola injeksi header (CRLF/Set-Cookie) pada URL"),
]


@dataclass(frozen=True, slots=True)
class AlertDraft:
    timestamp: datetime
    ip: str
    method: str
    url: str
    kind: str
    detector: str
    reason: str


@dataclass(slots=True)
class AnalysisResult:
    n_lines: int = 0  # baris yang berhasil di-parse dan dianalisis
    n_skipped: int = 0  # baris yang formatnya tidak dikenali
    alerts: list[AlertDraft] = field(default_factory=list)


def _parse(text: str) -> tuple[pd.DataFrame, int]:
    records = []
    skipped = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        record = parse_line(line)
        if record is None or record.url is None or record.method is None:
            skipped += 1
            continue
        records.append(asdict(record))
    frame = pd.DataFrame(records)
    if not frame.empty:
        frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
    return frame, skipped


def _bruteforce_alerts(frame: pd.DataFrame) -> list[AlertDraft]:
    alerts: list[AlertDraft] = []
    last_alert: dict[str, pd.Timestamp] = {}
    for row in frame[frame["rule_bruteforce"]].itertuples():
        previous = last_alert.get(row.ip)
        if previous is not None and (row.timestamp - previous).total_seconds() < (
            BRUTEFORCE_COOLDOWN_S
        ):
            continue
        last_alert[row.ip] = row.timestamp
        reason = (
            f"{row.login_count_win} percobaan login dalam 60 detik "
            f"({row.login_ratio_win:.0%} dari semua request IP ini)"
        )
        alerts.append(
            AlertDraft(
                timestamp=row.timestamp.to_pydatetime(),
                ip=row.ip,
                method=row.method,
                url=row.url,
                kind="bruteforce",
                detector="rule",
                reason=reason,
            )
        )
    return alerts


def analyze_log_text(text: str) -> AnalysisResult:
    """Analisis isi file log Nginx (format combined) dan kembalikan alert-nya."""
    frame, skipped = _parse(text)
    result = AnalysisResult(n_lines=len(frame), n_skipped=skipped)
    if frame.empty:
        return result

    frame = frame.sort_values("timestamp", kind="stable").reset_index(drop=True)
    frame = add_content_features(frame)
    frame = add_content_rules(frame)
    frame = add_behavior_features(frame)
    frame = add_bruteforce_rule(
        frame, threshold=BRUTEFORCE_THRESHOLD, min_ratio=BRUTEFORCE_MIN_RATIO
    )

    alerts: list[AlertDraft] = []
    for column, kind, reason in CONTENT_RULES:
        for row in frame[frame[column]].itertuples():
            alerts.append(
                AlertDraft(
                    timestamp=row.timestamp.to_pydatetime(),
                    ip=row.ip,
                    method=row.method,
                    url=row.url,
                    kind=kind,
                    detector="rule",
                    reason=reason,
                )
            )
    alerts.extend(_bruteforce_alerts(frame))
    alerts.sort(key=lambda a: (a.timestamp, a.ip, a.kind))
    result.alerts = alerts
    return result
