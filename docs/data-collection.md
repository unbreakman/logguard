# Pengumpulan Data

Dokumen ini menjelaskan dari mana dataset LogGuard berasal, bagaimana dibuat, dibersihkan,
dan apa keterbatasannya. File data mentah ada di `data/raw/` dan hasil olahan di
`data/processed/`. Keduanya sengaja **tidak** di-commit (lihat `.gitignore`); semuanya bisa
dibuat ulang dengan perintah di bawah.

## Ringkasan

| Sumber | Label | Baris | File mentah |
|---|---|---|---|
| Lab lokal (trafik normal) | `normal` | 28.485 | `lab_access.log` + `lab_labels.csv` |
| CSIC 2010, hanya GET | `normal` | 28.000 | `csic_access.log` + `csic_labels.csv` |
| CSIC 2010, hanya GET | `anomalous` | 15.088 | `csic_access.log` + `csic_labels.csv` |
| Sintetis (brute force) | `brute_force` | 7.169 | `bf_access.log` + `bf_labels.csv` |

Total 78.742 baris, semuanya dalam format log Nginx combined dan seluruhnya berada di
rentang 1 sampai 7 November 2026 (UTC). Label disimpan di file CSV terpisah dengan kolom
`line, timestamp_utc, ip, method, path, status, label, source`, sehingga label tidak
ditebak dari isi log. Kolom `source` bernilai `lab`, `csic`, atau `synthetic`.

## 1. Lab lokal

- Nginx (`127.0.0.1:8080`) di depan DVWA (security level Low), dijalankan dengan Docker
  Compose dari `lab/`. DVWA tidak punya port terbuka ke host.
- Nginx menulis log combined (waktu UTC) ke `data/raw/access.log` dan membaca IP dari
  header `X-Forwarded-For`, sehingga skrip bisa meniru banyak IP.
- Trafik normal dibuat oleh `scripts/generate_normal_traffic.py`: 1.000 sesi dari 150 IP
  (rentang dokumentasi RFC 5737), berisi login (kadang salah ketik password sekali),
  penjelajahan halaman dengan parameter wajar, dan pemuatan aset.
- **Waktu disimulasikan ulang.** Generator berjalan dalam hitungan menit, jadi tiap
  request diberi `sim_offset` (detik sejak 1 November 2026 00:00 UTC) dengan jeda berpikir
  manusia (lognormal, dibatasi 1 sampai 120 detik), bobot jam sibuk, dan jendela 7 hari.
  `scripts/retime_lab.py` menulis ulang cap waktu di log, mengurutkan, dan menulis
  `lab_access.log` + `lab_labels.csv` (rentang 1 Nov 05:00 sampai 7 Nov 23:32 UTC). Waktu
  lab karena itu adalah waktu simulasi, bukan jam dinding asli.

```powershell
docker compose -f lab/docker-compose.yml up -d
python scripts\generate_normal_traffic.py --sessions 1000 --seed 7 --pause 0.02
python scripts\retime_lab.py
```

Generator menambahkan (append) ke `labels.csv`. Kalau mengulang, reset dulu: hentikan
Nginx, hapus `access.log`, `error.log`, dan `labels.csv`, lalu jalankan Nginx lagi.

## 2. CSIC 2010

- Dataset publik HTTP CSIC 2010 (aplikasi toko online berbahasa Spanyol), diambil dari
  mirror Hugging Face `bridge4/CSIC2010_dataset_classification` karena situs resminya
  tidak bisa dijangkau. Mirror ini tidak resmi dan tidak mencantumkan lisensi.
- Label asli: `0` = normal, `1` = anomali. Jenis serangan **tidak** dilabeli.
- Hanya request **GET** yang dipakai (43.088 baris), karena body POST tidak tercatat di
  access log Nginx. Dibuang: 18.704 baris (POST, PUT, dan 727 pecahan body POST akibat
  artefak mirror).
- IP (`10.20.x.x`), waktu, status (200), dan ukuran response tidak ada di CSIC, jadi diisi
  nilai pengganti dengan distribusi yang sama untuk kedua label.

```powershell
python scripts\convert_csic.py
```

## 3. Brute force sintetis

CSIC tidak berisi brute force. Baris log dibuat oleh `scripts/synthesize_bruteforce_logs.py`
yang hanya menulis file (tidak mengirim request): 60 episode, satu IP per episode
(`203.0.113.x`), dengan dua varian (form login dan modul brute force DVWA) serta kecepatan
cepat dan lambat.

```powershell
python scripts\synthesize_bruteforce_logs.py
```

## 4. Pembersihan dan dataset akhir

Tiga sumber digabung dan dibersihkan oleh `scripts/build_dataset.py`, memakai modul
`src/logguard/parser/` (parser Nginx, penggabungan dengan label, dan `clean()`).

```powershell
$env:PYTHONPATH = "src"
python scripts\build_dataset.py
```

Aturan pembersihan:

- Penggabungan log dan label diperiksa per baris (IP, method, URL, dan status harus sama).
  Pada data ini tidak ada baris yang cacat maupun tidak konsisten (0 dibuang).
- Baris dengan method, URL, atau protokol kosong dibuang.
- Duplikat persis **dipertahankan** dan hanya dihitung (343 baris). Resolusi waktu log
  hanya 1 detik, sehingga request identik di detik yang sama adalah sinyal sah (misalnya
  brute force).
- Data diurutkan menurut waktu, diberi `id` unik, dan kolom `is_attack` (label bukan
  `normal`).

Hasil: `data/processed/dataset.parquet` (78.742 baris, 14 kolom: `id, line, ip, timestamp,
method, url, protocol, status, size, referer, user_agent, label, source, is_attack`).
Proporsi serangan 28,3%. Eksplorasi data ada di `notebooks/01_eda.ipynb`, dan fitur yang
diturunkan dibahas di `docs/feature-engineering.md`.

## Keterbatasan

- **Data sintetis dan pengganti.** IP, waktu, status, dan ukuran pada baris CSIC adalah
  nilai pengganti. Baris CSIC hanya cocok untuk fitur isi request (URL, payload), bukan
  fitur perilaku (laju request per IP). Jika semua data dicampur, fitur perilaku bisa
  membocorkan sumber data.
- **Brute force bersifat sintetis.** Hasil deteksi brute force harus dilaporkan sebagai
  "diuji pada data sintetis".
- **Bias sumber.** IP penyerang (`203.0.113.x`) dan User-Agent `python-requests` / `curl`
  hanya muncul di serangan. IP dan User-Agent **tidak boleh** dipakai sebagai fitur ML.
- **Keragaman URL lab rendah.** Trafik normal lab hanya memuat 31 URL unik dari 28.485
  baris. Model bisa belajar "URL ini berarti lab, jadi normal" alih-alih pola normal yang
  sesungguhnya (confounding sumber dan label). Pembagian train/test perlu dikelompokkan
  per URL atau sesi.
- **Status HTTP tidak informatif.** Tidak ada status 400 ke atas di seluruh dataset, jadi
  fitur seperti rasio status error tidak bisa dipakai di data ini.
- **Waktu lab adalah simulasi** (lihat bagian 1), jadi pola waktunya mencerminkan asumsi
  kami, bukan pengguna sungguhan.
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