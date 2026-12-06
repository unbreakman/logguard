"""Fitur perilaku per IP dengan sliding window.

Untuk tiap baris, fitur dihitung dari request IP yang sama dalam WINDOW detik terakhir
(termasuk request itu sendiri). Hanya melihat ke belakang, tidak pernah ke masa depan,
jadi tidak ada kebocoran informasi dari request sesudahnya.

Struktur data per IP:
- deque berisi (waktu, url, is_login), request terlama di kiri
- Counter (hash map) url -> jumlah, untuk menghitung URL unik di jendela

Tiap request masuk deque sekali dan keluar sekali, jadi total kerja O(n) untuk n baris
(O(1) teramortisasi per baris). Memori: O(request di dalam jendela) per IP.

Catatan: IP data CSIC adalah nilai pengganti acak, jadi fitur ini hanya bermakna untuk
baris lab dan sintetis (lihat docs/data-collection.md).
"""

from __future__ import annotations

from collections import Counter, deque

import pandas as pd

WINDOW_SECONDS = 60
FIRST_GAP = 3600.0  # nilai gap untuk request pertama sebuah IP
LOGIN_PREFIXES = ("/login.php", "/vulnerabilities/brute")

BEHAVIOR_COLUMNS = [
    "req_count_win",
    "login_count_win",
    "login_ratio_win",
    "unique_urls_win",
    "gap_prev_s",
]


class _IpWindow:
    """Keadaan jendela untuk satu IP."""

    __slots__ = ("events", "urls", "logins", "last_ts")

    def __init__(self) -> None:
        self.events: deque[tuple[float, str, bool]] = deque()
        self.urls: Counter[str] = Counter()
        self.logins = 0
        self.last_ts: float | None = None

    def evict(self, now: float, window: float) -> None:
        """Buang request yang sudah di luar jendela (umur >= window)."""
        while self.events and now - self.events[0][0] >= window:
            _, url, is_login = self.events.popleft()
            self.urls[url] -= 1
            if self.urls[url] == 0:
                del self.urls[url]
            self.logins -= is_login


def _is_login(url: str) -> bool:
    return url.partition("?")[0].startswith(LOGIN_PREFIXES)


def add_behavior_features(frame: pd.DataFrame, window: float = WINDOW_SECONDS) -> pd.DataFrame:
    """Tambahkan fitur perilaku. Frame harus sudah urut waktu (clean() sudah mengurutkan)."""
    if not frame["timestamp"].is_monotonic_increasing:
        raise ValueError("frame harus diurutkan berdasarkan timestamp")

    epoch = pd.Timestamp("1970-01-01", tz="UTC")
    times = ((frame["timestamp"] - epoch).dt.total_seconds()).tolist()
    ips = frame["ip"].tolist()
    urls = frame["url"].tolist()

    states: dict[str, _IpWindow] = {}
    cols: dict[str, list[float]] = {name: [] for name in BEHAVIOR_COLUMNS}

    for now, ip, url in zip(times, ips, urls, strict=True):
        state = states.get(ip)
        if state is None:
            state = states[ip] = _IpWindow()
        state.evict(now, window)

        is_login = _is_login(url)
        state.events.append((now, url, is_login))
        state.urls[url] += 1
        state.logins += is_login

        count = len(state.events)
        cols["req_count_win"].append(count)
        cols["login_count_win"].append(state.logins)
        cols["login_ratio_win"].append(state.logins / count)
        cols["unique_urls_win"].append(len(state.urls))
        cols["gap_prev_s"].append(FIRST_GAP if state.last_ts is None else now - state.last_ts)
        state.last_ts = now

    out = frame.copy()
    for name, values in cols.items():
        out[name] = values
    return out
