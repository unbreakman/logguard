# Baseline Rule-Based (Tahap 6)

Detektor rule-based ini adalah pembanding untuk model ML di Tahap 7. Kode ada di
`src/logguard/detectors/`. Evaluasi dijalankan dengan `scripts/evaluate_rules.py` (aturan
isi request) dan `scripts/sweep_bruteforce.py` (aturan brute force), keduanya membaca
`data/processed/features.parquet`.

## 1. Aturan isi request (`rules.py`)

Dievaluasi pada data CSIC (43.088 baris: 28.000 normal, 15.088 anomalous).

| Aturan | Cara kerja |
|---|---|
| `rule_sqli` | pola SQL injection pada URL yang sudah di-decode (`sql_hits > 0`) |
| `rule_xss` | pola XSS (`xss_hits > 0`) |
| `rule_traversal` | pola path traversal (`traversal_hits > 0`) |
| `rule_scan` | path meminta file cadangan/sensitif (`.bak`, `.old`, `.inc`, `.htr`, `~`, dll.) atau path bawaan server (`/iisadmpwd`, `/iissamples`, `/samples`, `/scripts`, dll.) |
| `rule_crlf` | URL (setelah decode dua kali) memuat `%0d%0a` atau `Set-Cookie` |

`alert_content` menyala bila salah satu aturan menyala.

### Hasil pada CSIC

| Ukuran | Nilai |
|---|---|
| Precision | 1,000 |
| Recall | 0,352 |
| F1 | 0,520 |
| TP / FP / FN | 5.305 / 0 / 9.783 |

Tiap aturan sendiri-sendiri:

| Aturan | Serangan tertangkap | Recall | False positive |
|---|---|---|---|
| `rule_sqli` | 1.115 | 0,074 | 0 |
| `rule_xss` | 752 | 0,050 | 0 |
| `rule_traversal` | 97 | 0,006 | 0 |
| `rule_scan` | 2.903 | 0,192 | 0 |
| `rule_crlf` | 540 | 0,036 | 0 |

Aturan isi tidak menyala sama sekali pada 28.485 baris lab normal maupun 7.169 baris brute
force sintetis.

Kesimpulan: presisi sempurna, tetapi hanya sekitar sepertiga serangan CSIC tertangkap.
Sebelum aturan scanning dan CRLF ditambahkan, recall sekitar 13%.

## 2. Aturan brute force (`bruteforce.py`)

Menyala bila, dalam jendela 60 detik, sebuah IP punya `login_count_win >= threshold` dan
`login_ratio_win >= min_ratio` (porsi request ke halaman login dari semua requestnya).
Dievaluasi pada lab + sintetis (35.654 baris, 7.169 brute force, 56 IP penyerang, 150 IP
normal).

| Ambang | Min. rasio | Precision | Recall | F1 | FP baris | IP penyerang terdeteksi | IP normal ditandai |
|---|---|---|---|---|---|---|---|
| 10 | 0,00 | 1,000 | 0,838 | 0,912 | 0 | 85,7% | 0,0% |
| 8 | 0,00 | 0,999 | 0,881 | 0,936 | 6 | 85,7% | 0,7% |
| 5 | 0,80 | 1,000 | 0,959 | 0,979 | 0 | 100% | 0,0% |
| **5** | **0,90** | **1,000** | **0,959** | **0,979** | **0** | **100%** | **0,0%** |
| 4 | 0,90 | 1,000 | 0,975 | 0,987 | 0 | 100% | 0,0% |
| 3 | 0,90 | 1,000 | 0,983 | 0,992 | 0 | 100% | 0,0% |
| 3 | 0,95 | 1,000 | 0,983 | 0,992 | 0 | 100% | 0,0% |
| 5 | 0,95 | 1,000 | 0,959 | 0,979 | 0 | 100% | 0,0% |

Tanpa batas rasio, ambang 5 menandai 34% IP normal dan ambang 3 menandai 96%, karena
pengguna lab yang login berkali-kali terlihat seperti penyerang. Batas rasio login
memisahkan keduanya.

Nilai yang dipakai: **ambang 5, rasio minimal 0,9**. Hasilnya setara ambang 3 pada data ini,
tetapi lebih aman untuk dunia nyata (ambang 3 bisa menandai pengguna yang salah ketik
password tiga kali berturut-turut).

## 3. Keterbatasan

- Aturan scanning dan CRLF dibuat setelah melihat contoh serangan dari data CSIC yang sama,
  dan ambang brute force dipilih pada data yang sama dengan evaluasinya. Angka di atas
  karena itu optimistis. Perbandingan yang adil dengan ML harus memakai data uji terpisah
  (Tahap 7).
- Brute force sintetis dibuat dengan hampir semua request ke halaman login. Penyerang nyata
  sering menyelipkan request lain, sehingga rasio login lebih rendah. Hasil harus
  dilaporkan sebagai "diuji pada data sintetis".
- Aturan brute force hanya berlaku pada data dengan IP bermakna (lab dan sintetis), bukan
  CSIC.
- Serangan CSIC yang lolos (9.783) diduga sebagian besar manipulasi parameter (nama
  parameter diubah) dan path aneh. Dugaan ini belum diverifikasi, karena jenis serangan
  CSIC tidak dilabeli.
- Daftar path login dan path pemindai disetel untuk DVWA dan CSIC.