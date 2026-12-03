"""Pembuat trafik normal untuk lab LogGuard.

HANYA untuk lab lokal milik sendiri (Nginx + DVWA di 127.0.0.1:8080).
Meniru pengguna biasa dari banyak IP. Tiap request dikirim sungguhan (jadi tercatat di
access.log Nginx dengan waktu asli) dan dicatat ke data/raw/labels.csv dengan label
"normal", id sesi, serta `sim_offset`: waktu simulasi dalam detik sejak awal jendela
7 hari (jeda baca manusia dan ritme siang-malam). Waktu simulasi dipakai oleh
scripts/retime_lab.py untuk menulis ulang stempel waktu log.
"""

from __future__ import annotations

import argparse
import csv
import random
import re
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

BASE_URL = "http://127.0.0.1:8080"
LABELS_PATH = Path("data/raw/labels.csv")
HEADER = ["timestamp_utc", "ip", "method", "path", "status", "label", "session", "sim_offset"]
TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]")
DAY_SECONDS = 24 * 3600
WINDOW_DAYS = 7
HOUR_WEIGHTS = [1, 1, 1, 1, 1, 2, 4, 8, 12, 14, 14, 13, 12, 13, 14, 14, 13, 12, 10, 8, 6, 4, 3, 2]

# Rentang IP dokumentasi (RFC 5737), aman dipakai untuk simulasi
NORMAL_IPS = [f"198.51.100.{n}" for n in range(10, 110)]
NORMAL_IPS += [f"192.0.2.{n}" for n in range(10, 60)]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.1 Safari/605.1.15",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1",
]

PAGES = [
    "/index.php",
    "/instructions.php",
    "/about.php",
    "/security.php",
    "/vulnerabilities/sqli/",
    "/vulnerabilities/xss_r/",
    "/vulnerabilities/xss_s/",
    "/vulnerabilities/brute/",
]
ASSETS = [
    "/dvwa/css/main.css",
    "/dvwa/js/dvwaPage.js",
    "/dvwa/images/logo.png",
    "/favicon.ico",
]
NAMES = ["Budi", "Siti", "Andi", "Dewi", "Rina", "Agus", "Wulan", "Joko"]


class Client:
    """Satu pengguna: punya IP tetap, sesi sendiri, dan mencatat setiap request."""

    def __init__(self, ip, user_agent, writer, rng, pause, session, start):
        self.ip = ip
        self.writer = writer
        self.rng = rng
        self.pause = pause
        self.session = session
        self.clock = start  # waktu simulasi (detik sejak awal jendela)
        self.label = "normal"
        self.http = requests.Session()
        self.http.headers.update({"User-Agent": user_agent, "X-Forwarded-For": ip})
        self.http.cookies.set("security", "low")

    def request(self, method, path, delay, **kwargs):
        self.clock += delay
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        resp = self.http.request(
            method, BASE_URL + path, timeout=10, allow_redirects=False, **kwargs
        )
        row = [stamp, self.ip, method, path, resp.status_code, self.label, self.session]
        self.writer.writerow([*row, f"{self.clock:.3f}"])
        time.sleep(self.rng.uniform(0, self.pause))
        return resp

    def get(self, path, delay):
        return self.request("GET", path, delay)

    def post(self, path, data, delay):
        return self.request("POST", path, delay, data=data)


def quick(rng):
    """Jeda singkat: browser memuat aset setelah halaman."""
    return rng.uniform(0.05, 0.4)


def think(rng):
    """Jeda baca manusia antar halaman (median sekitar 6 detik)."""
    return min(max(rng.lognormvariate(1.8, 0.8), 1.0), 120.0)


def session_start(rng):
    """Waktu mulai sesi: hari acak di jendela 7 hari, jam mengikuti ritme siang-malam."""
    day = rng.randrange(WINDOW_DAYS)
    hour = rng.choices(range(24), weights=HOUR_WEIGHTS)[0]
    return day * DAY_SECONDS + hour * 3600 + rng.uniform(0, 3600)


def login(client, rng):
    passwords = ["password"]
    if rng.random() < 0.1:  # salah ketik password sekali, wajar untuk pengguna biasa
        passwords.insert(0, "passw0rd")
    for password in passwords:
        page = client.get("/login.php", think(rng))
        client.get("/dvwa/css/login.css", quick(rng))
        client.get("/dvwa/images/login_logo.png", quick(rng))
        match = TOKEN_RE.search(page.text)
        form = {
            "username": "admin",
            "password": password,
            "Login": "Login",
            "user_token": match.group(1) if match else "",
        }
        client.post("/login.php", form, rng.uniform(3, 15))
    client.get("/index.php", quick(rng))


def pick_path(rng):
    page = rng.choice(PAGES)
    if rng.random() < 0.6:
        if page == "/vulnerabilities/sqli/":
            return f"{page}?id={rng.randint(1, 5)}&Submit=Submit"
        if page == "/vulnerabilities/xss_r/":
            return f"{page}?name={rng.choice(NAMES)}"
        if page == "/vulnerabilities/brute/":
            password = rng.choice(["password", "password", "abc123"])
            return f"{page}?username=admin&password={password}&Login=Login"
    return page


def run_session(client, rng):
    login(client, rng)
    for _ in range(rng.randint(3, 12)):
        client.get(pick_path(rng), think(rng))
        for asset in rng.sample(ASSETS, k=rng.randint(1, 3)):
            client.get(asset, quick(rng))
    if rng.random() < 0.5:
        client.get("/logout.php", think(rng))


def main():
    parser = argparse.ArgumentParser(description="Pembuat trafik normal (lab lokal saja)")
    parser.add_argument("--sessions", type=int, default=20, help="jumlah sesi pengguna")
    parser.add_argument("--pause", type=float, default=0.05, help="jeda acak maksimum (detik)")
    parser.add_argument("--seed", type=int, default=None, help="seed acak, agar bisa diulang")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    LABELS_PATH.parent.mkdir(parents=True, exist_ok=True)
    is_new = not LABELS_PATH.exists()
    try:
        with LABELS_PATH.open("a", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            if is_new:
                writer.writerow(HEADER)
            for number in range(1, args.sessions + 1):
                client = Client(
                    rng.choice(NORMAL_IPS),
                    rng.choice(USER_AGENTS),
                    writer,
                    rng,
                    args.pause,
                    number,
                    session_start(rng),
                )
                run_session(client, rng)
                if number % 50 == 0:
                    print(f"{number}/{args.sessions} sesi selesai")
    except requests.RequestException as exc:
        raise SystemExit(f"Lab tidak bisa dijangkau: {exc}") from exc
    print(f"Selesai: {args.sessions} sesi, label ditulis ke {LABELS_PATH}")


if __name__ == "__main__":
    main()
