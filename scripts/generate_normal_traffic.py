"""Pembuat trafik normal untuk lab LogGuard.

HANYA untuk lab lokal milik sendiri (Nginx + DVWA di 127.0.0.1:8080).
Meniru pengguna biasa dari banyak IP, dan mencatat tiap request ke
data/raw/labels.csv dengan label "normal".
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
HEADER = ["timestamp_utc", "ip", "method", "path", "status", "label"]
TOKEN_RE = re.compile(r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]")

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

    def __init__(self, ip, user_agent, writer, rng, pause):
        self.ip = ip
        self.writer = writer
        self.rng = rng
        self.pause = pause
        self.label = "normal"
        self.http = requests.Session()
        self.http.headers.update({"User-Agent": user_agent, "X-Forwarded-For": ip})
        self.http.cookies.set("security", "low")

    def request(self, method, path, **kwargs):
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        resp = self.http.request(
            method, BASE_URL + path, timeout=10, allow_redirects=False, **kwargs
        )
        self.writer.writerow([stamp, self.ip, method, path, resp.status_code, self.label])
        time.sleep(self.rng.uniform(0, self.pause))
        return resp

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, data):
        return self.request("POST", path, data=data)


def login(client, rng):
    passwords = ["password"]
    if rng.random() < 0.1:  # salah ketik password sekali, wajar untuk pengguna biasa
        passwords.insert(0, "passw0rd")
    for password in passwords:
        page = client.get("/login.php")
        client.get("/dvwa/css/login.css")
        client.get("/dvwa/images/login_logo.png")
        match = TOKEN_RE.search(page.text)
        form = {
            "username": "admin",
            "password": password,
            "Login": "Login",
            "user_token": match.group(1) if match else "",
        }
        client.post("/login.php", form)
    client.get("/index.php")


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
        client.get(pick_path(rng))
        for asset in rng.sample(ASSETS, k=rng.randint(1, 3)):
            client.get(asset)
    if rng.random() < 0.5:
        client.get("/logout.php")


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
                    rng.choice(NORMAL_IPS), rng.choice(USER_AGENTS), writer, rng, args.pause
                )
                run_session(client, rng)
                if number % 50 == 0:
                    print(f"{number}/{args.sessions} sesi selesai")
    except requests.RequestException as exc:
        raise SystemExit(f"Lab tidak bisa dijangkau: {exc}") from exc
    print(f"Selesai: {args.sessions} sesi, label ditulis ke {LABELS_PATH}")


if __name__ == "__main__":
    main()
