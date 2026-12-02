# Pengumpulan Data

Dokumen ini menjelaskan dari mana dataset LogGuard berasal, bagaimana dibuat, dan apa
keterbatasannya. File data mentah ada di `data/raw/` dan sengaja **tidak** di-commit
(lihat `.gitignore`); semuanya bisa dibuat ulang dengan perintah di bawah.

## Ringkasan

| Sumber | Label | Baris | Format |
|---|---|---|---|
| Lab lokal (trafik normal) | `normal` | 28.568 | `access.log` + `labels.csv` |
| CSIC 2010, hanya GET | `normal` | 28.000 | `csic_access.log` + `csic_labels.csv` |
| CSIC 2010, hanya GET | `anomalous` | 15.088 | `csic_access.log` + `csic_labels.csv` |
| Sintetis (brute force) | `brute_force` | 7.169 | `bf_access.log` + `bf_labels.csv` |

Total sekitar 78.800 baris, semuanya dalam format log Nginx combined. Label disimpan di
file CSV terpisah dengan kolom `line, timestamp_utc, ip, method, path, status, label,
source`, sehingga label tidak ditebak dari isi log.

## 1. Lab lokal

- Nginx (`127.0.0.1:8080`) di depan DVWA (security level Low), dijalankan dengan Docker
  Compose dari `lab/`. DVWA tidak punya port terbuka ke host.
- Nginx menulis log combined ke `data/raw/access.log` dan membaca IP dari header
  `X-Forwarded-For`, sehingga skrip bisa meniru banyak IP.
- Trafik normal dibuat oleh `scripts/generate_normal_traffic.py`: 1.000 sesi dari 150 IP
  (rentang dokumentasi RFC 5737), berisi login (kadang salah ketik password sekali),
  penjelajahan halaman dengan parameter wajar, dan pemuatan aset.

```powershell
docker compose -f lab/docker-compose.yml up -d
python scripts\generate_normal_traffic.py --sessions 1000 --seed 7 --pause 0.02
```

## 2. CSIC 2010

- Dataset publik HTTP CSIC 2010 (aplikasi toko online berbahasa Spanyol), diambil dari
  mirror Hugging Face `bridge4/CSIC2010_dataset_classification` karena situs resminya
  tidak bisa dijangkau. Mirror ini tidak resmi dan tidak mencantumkan lisensi.
- Label asli: `0` = normal, `1` = anomali. Jenis serangan **tidak** dilabeli.
- Hanya request **GET** yang dipakai (43.088 baris), karena body POST tidak tercatat di
  access log Nginx. Dibuang: 18.704 baris (POST, PUT, dan 727 pecahan body POST akibat
  artefak mirror).
- IP, waktu, status, dan ukuran response tidak ada di CSIC, jadi diisi nilai pengganti
  dengan distribusi yang sama untuk kedua label.

```powershell
python scripts\convert_csic.py
```

## 3. Brute force sintetis

CSIC tidak berisi brute force. Baris log dibuat oleh `scripts/synthesize_bruteforce_logs.py`
yang hanya menulis file (tidak mengirim request): 60 episode, satu IP per episode, dengan
dua varian (form login dan modul brute force DVWA) serta kecepatan cepat dan lambat.

```powershell
python scripts\synthesize_bruteforce_logs.py
```

## Keterbatasan

- **Data sintetis dan pengganti.** IP, waktu, status, dan ukuran pada baris CSIC adalah
  nilai pengganti. Baris CSIC hanya cocok untuk fitur isi request (URL, payload), bukan
  fitur perilaku (laju request, rasio status error).
- **Brute force bersifat sintetis.** Hasil deteksi brute force harus dilaporkan sebagai
  "diuji pada data sintetis".
- **Bias sumber.** IP penyerang (`203.0.113.x`) dan User-Agent `python-requests` / `curl`
  hanya muncul di serangan. IP dan User-Agent **tidak boleh** dipakai sebagai fitur ML.
- **Waktu tidak seragam.** Trafik lab tercatat dalam hitungan menit (waktu asli), sedangkan
  CSIC dan sintetis tersebar di 1 sampai 7 November 2026. Rentang waktu perlu diseragamkan
  sebelum fitur jendela waktu (Tahap 5).
- **Serangan POST tidak tercakup.** Serangan yang payload-nya ada di body POST tidak
  terlihat di access log, sehingga dibuang dari dataset.
- **Jenis serangan CSIC tidak dilabeli**, jadi pembagian SQLi, XSS, dan path traversal
  belum tersedia sebagai kelas terpisah.

## Etika

Semua trafik lab dibuat hanya terhadap lab lokal milik sendiri. Dataset tidak memuat data
pengguna nyata. Semua IP berasal dari rentang dokumentasi (RFC 5737) atau jaringan privat.

## Sitasi

Giménez, C. T., Villegas, A. P., & Álvarez Marañón, G. HTTP Dataset CSIC 2010.
Information Security Institute, CSIC (Spanish National Research Council).
https://www.tic.itefi.csic.es/dataset/