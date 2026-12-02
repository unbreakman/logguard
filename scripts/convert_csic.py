"""Ubah dataset CSIC 2010 (mirror Hugging Face) menjadi log format Nginx combined.

Hanya request GET yang dipakai, karena body POST tidak tercatat di access log Nginx.
IP, waktu, status, dan ukuran response TIDAK ada di CSIC, jadi diisi nilai pengganti
yang distribusinya sama untuk kedua label (agar tidak membocorkan label). Karena itu
baris-baris ini ditandai source=csic dan hanya cocok untuk fitur isi request (URL),
bukan fitur perilaku.
"""

from __future__ import annotations

import argparse
import csv
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

SRC_DIR = Path("data/raw/csic2010")
OUT_LOG = Path("data/raw/csic_access.log")
OUT_LABELS = Path("data/raw/csic_labels.csv")
HEADER = ["line", "timestamp_utc", "ip", "method", "path", "status", "label", "source"]
ABS_URL_RE = re.compile(r"^https?://[^/]+")
START = datetime(2026, 11, 1, tzinfo=timezone.utc)
WINDOW_SECONDS = 7 * 24 * 3600


def escape(text):
    """Escape seperti Nginx: backslash, tanda kutip, dan karakter kontrol."""
    text = text.replace("\\", "\\x5C").replace('"', "\\x22")
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02X}" for ch in text)


def parse_get(raw):
    """Kembalikan (target, proto, user_agent), atau None kalau bentuknya tidak dikenali."""
    lines = raw.replace("\\n", "\n").splitlines()
    if not lines:
        return None
    _, _, rest = lines[0].partition(" ")
    target, _, proto = rest.rpartition(" ")
    if not target or not proto.startswith("HTTP/"):
        return None
    target = ABS_URL_RE.sub("", target) or "/"
    agent = "-"
    for line in lines[1:]:
        if line.lower().startswith("user-agent:"):
            agent = line.split(":", 1)[1].strip() or "-"
            break
    return target, proto, agent


def main():
    parser = argparse.ArgumentParser(description="Konversi CSIC 2010 ke log Nginx combined")
    parser.add_argument("--seed", type=int, default=42, help="seed acak, agar bisa diulang")
    args = parser.parse_args()
    rng = random.Random(args.seed)

    frames = [pd.read_parquet(SRC_DIR / name) for name in ("train.parquet", "test.parquet")]
    data = pd.concat(frames, ignore_index=True)

    rows = []
    not_get = 0
    unparsed = 0
    for raw, label in zip(data["requests"], data["label"], strict=True):
        if not raw.startswith("GET "):
            not_get += 1
            continue
        parsed = parse_get(raw)
        if parsed is None:
            unparsed += 1
            continue
        rows.append((*parsed, "anomalous" if label == 1 else "normal"))

    rng.shuffle(rows)
    offsets = sorted(rng.randrange(WINDOW_SECONDS) for _ in rows)
    ips = [f"10.20.{a}.{b}" for a in range(1, 6) for b in range(1, 101)]

    OUT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with OUT_LOG.open("w", encoding="utf-8", newline="\n") as log:
        with OUT_LABELS.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(HEADER)
            for number, (offset, row) in enumerate(zip(offsets, rows, strict=True), start=1):
                target, proto, agent, label = row
                moment = START + timedelta(seconds=offset)
                when = moment.strftime("%d/%b/%Y:%H:%M:%S +0000")
                stamp = moment.strftime("%Y-%m-%dT%H:%M:%S")
                ip = rng.choice(ips)
                size = rng.randint(300, 15000)
                log.write(
                    f'{ip} - - [{when}] "GET {escape(target)} {proto}" 200 {size} "-" '
                    f'"{escape(agent)}"\n'
                )
                writer.writerow([number, stamp, ip, "GET", target, 200, label, "csic"])

    print(f"Ditulis: {len(rows)} baris GET ke {OUT_LOG}")
    print(f"Dibuang: {not_get} bukan GET, {unparsed} gagal diparse")


if __name__ == "__main__":
    main()
