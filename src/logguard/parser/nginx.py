"""Parser log akses Nginx (format combined) menjadi tabel terstruktur."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

LOG_PATTERN = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-) '
    r'"(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)"$'
)
TIME_PATTERN = re.compile(
    r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$"
)
HEX_ESCAPE = re.compile(rb"\\x([0-9A-Fa-f]{2})")
MONTH_NAMES = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec"
MONTHS = {name: number for number, name in enumerate(MONTH_NAMES.split(), start=1)}
COLUMNS = [
    "ip",
    "timestamp",
    "method",
    "url",
    "protocol",
    "status",
    "size",
    "referer",
    "user_agent",
]


@dataclass(frozen=True, slots=True)
class LogRecord:
    ip: str
    timestamp: datetime  # selalu UTC
    method: str | None
    url: str | None  # path beserta query string
    protocol: str | None
    status: int
    size: int
    referer: str
    user_agent: str


def unescape(text: str) -> str:
    """Balikkan escape \\xNN buatan Nginx (byte UTF-8) ke teks aslinya."""
    if "\\x" not in text:
        return text
    data = HEX_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), text.encode("utf-8"))
    return data.decode("utf-8", errors="replace")


def parse_time(text: str) -> datetime | None:
    """Ubah waktu Nginx (mis. 01/Dec/2026:11:25:34 +0700) menjadi datetime UTC."""
    match = TIME_PATTERN.match(text)
    if match is None:
        return None
    day, month, year, hour, minute, second, sign, off_hour, off_minute = match.groups()
    month_number = MONTHS.get(month)
    if month_number is None:
        return None
    offset = timedelta(hours=int(off_hour), minutes=int(off_minute))
    if sign == "-":
        offset = -offset
    try:
        naive = datetime(int(year), month_number, int(day), int(hour), int(minute), int(second))
        local = naive.replace(tzinfo=timezone(offset))
    except ValueError:
        return None
    return local.astimezone(timezone.utc)


def split_request(request: str) -> tuple[str | None, str | None, str | None]:
    """Pecah '"GET /a?b=1 HTTP/1.1"' menjadi (method, url, protocol)."""
    parts = request.split(" ")
    if len(parts) < 3 or not parts[-1].startswith("HTTP/"):
        return None, None, None
    return unescape(parts[0]), unescape(" ".join(parts[1:-1])), parts[-1]


def parse_line(line: str) -> LogRecord | None:
    """Parse satu baris log. Mengembalikan None kalau formatnya tidak dikenali."""
    match = LOG_PATTERN.match(line.rstrip("\r\n"))
    if match is None:
        return None
    timestamp = parse_time(match["time"])
    if timestamp is None:
        return None
    method, url, protocol = split_request(match["request"])
    size = match["size"]
    return LogRecord(
        ip=match["ip"],
        timestamp=timestamp,
        method=method,
        url=url,
        protocol=protocol,
        status=int(match["status"]),
        size=0 if size == "-" else int(size),
        referer=unescape(match["referer"]),
        user_agent=unescape(match["agent"]),
    )


def read_log(path: str | Path) -> tuple[pd.DataFrame, list[int]]:
    """Baca file log. Mengembalikan (tabel, nomor baris yang gagal diparse).

    Kolom `line` berisi nomor baris asli (mulai dari 1) di file log.
    """
    records = []
    line_numbers = []
    bad_lines = []
    with Path(path).open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            record = parse_line(line)
            if record is None:
                bad_lines.append(number)
                continue
            records.append(asdict(record))
            line_numbers.append(number)
    frame = pd.DataFrame(records, columns=COLUMNS)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
    frame.insert(0, "line", line_numbers)
    return frame, bad_lines
