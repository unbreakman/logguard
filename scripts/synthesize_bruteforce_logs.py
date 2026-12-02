"""Buat log brute force SINTETIS (baris log buatan) untuk melengkapi dataset LogGuard.

Skrip ini TIDAK mengirim request ke mana pun. Ia hanya menulis baris log format Nginx
combined dan file label ke data/raw/, meniru pola login gagal berulang dari satu IP
yang tampak di access.log lab: lonjakan POST /login.php (302) atau GET ke
/vulnerabilities/brute/ dengan nilai password yang terus berganti.
"""

from __future__ import annotations

import argparse
import csv
import random
import string
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT_LOG = Path("data/raw/bf_access.log")
OUT_LABELS = Path("data/raw/bf_labels.csv")
HEADER = ["line", "timestamp_utc", "ip", "method", "path", "status", "label", "source"]
LABEL = "brute_force"
SOURCE = "synthetic"
START = datetime(2026, 11, 1, tzinfo=timezone.utc)
WINDOW_SECONDS = 7 * 24 * 3600

# Rentang IP dokumentasi (RFC 5737)
ATTACKER_IPS = [f"203.0.113.{n}" for n in range(1, 255)]
USER_AGENTS = [
    "python-requests/2.34.2",
    "curl/8.9.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/130.0.0.0 Safari/537.36",
]
USERNAMES = ["admin", "gordonb", "pablo", "smithy", "1337"]
ALPHABET = string.ascii_lowercase + string.digits


def make_episode(rng, start_offset):
    """Satu episode: satu IP mencoba login berulang kali. Mengembalikan daftar baris."""
    ip = rng.choice(ATTACKER_IPS)
    agent = rng.choice(USER_AGENTS)
    use_form = rng.random() < 0.5
    slow = rng.random() < 0.3
    attempts = rng.randint(20, 60) if slow else rng.randint(40, 160)
    gap = (5.0, 20.0) if slow else (0.2, 2.0)
    username = rng.choice(USERNAMES)

    clock = float(start_offset)
    rows = []
    for _ in range(attempts):
        clock += rng.uniform(*gap)
        if use_form:
            rows.append((clock, ip, agent, "GET", "/login.php", 200, rng.randint(1500, 1560)))
            rows.append((clock + rng.uniform(0.05, 0.3), ip, agent, "POST", "/login.php", 302, 0))
        else:
            guess = "".join(rng.choices(ALPHABET, k=rng.randint(5, 9)))
            path = f"/vulnerabilities/brute/?username={username}&password={guess}&Login=Login"
            rows.append((clock, ip, agent, "GET", path, 200, rng.randint(1440, 1500)))
    return rows


def main():
    parser = argparse.ArgumentParser(description="Buat log brute force sintetis (offline)")
    parser.add_argument("--episodes", type=int, default=60, help="jumlah episode serangan")
    parser.add_argument("--seed", type=int, default=42, help="seed acak, agar bisa diulang")
    args = parser.parse_args()
    rng = random.Random(args.seed)

    rows = []
    for _ in range(args.episodes):
        rows.extend(make_episode(rng, rng.randrange(WINDOW_SECONDS)))
    rows.sort(key=lambda row: row[0])

    OUT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with OUT_LOG.open("w", encoding="utf-8", newline="\n") as log:
        with OUT_LABELS.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(HEADER)
            for number, row in enumerate(rows, start=1):
                clock, ip, agent, method, path, status, size = row
                moment = START + timedelta(seconds=clock)
                when = moment.strftime("%d/%b/%Y:%H:%M:%S +0000")
                stamp = moment.strftime("%Y-%m-%dT%H:%M:%S")
                log.write(
                    f'{ip} - - [{when}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"\n'
                )
                writer.writerow([number, stamp, ip, method, path, status, LABEL, SOURCE])

    print(f"Ditulis: {len(rows)} baris ke {OUT_LOG}")


if __name__ == "__main__":
    main()
