# Feature Engineering (Tahap 5)

Dokumen ini menjelaskan fitur yang dihitung dari `data/processed/dataset.parquet`, cara
menghitungnya, dan analisis kompleksitasnya. Kode ada di `src/logguard/features/`. Tabel
fitur dibangun oleh `scripts/build_features.py` ke `data/processed/features.parquet`.

## 1. Fitur isi request (`content.py`)

Hanya memakai isi URL. IP dan User-Agent sengaja tidak dipakai.

| Fitur | Arti |
|---|---|
| `url_len` | panjang URL |
| `path_len` | panjang bagian path (sebelum `?`) |
| `n_params` | jumlah parameter query |
| `special_ratio` | rasio karakter di luar `A-Za-z0-9/._-` terhadap panjang URL |
| `digit_ratio` | rasio digit terhadap panjang URL |
| `n_percent` | jumlah karakter `%` (indikasi URL-encoding) |
| `sql_hits` | jumlah kecocokan pola SQL injection (setelah URL di-decode dua kali) |
| `xss_hits` | jumlah kecocokan pola XSS (setelah decode) |
| `traversal_hits` | jumlah kecocokan pola path traversal (setelah decode) |

URL di-decode dua kali supaya double encoding (misalnya `%2527`) ikut terbaca.

## 2. Fitur perilaku (`behavior.py`)

Dihitung per IP dengan sliding window 60 detik. Jendela berisi request IP yang sama
dalam 60 detik terakhir, termasuk request itu sendiri. Jendela hanya melihat ke belakang,
tidak pernah ke masa depan, jadi tidak ada kebocoran informasi dari request sesudahnya.

| Fitur | Arti |
|---|---|
| `req_count_win` | jumlah request IP itu dalam jendela |
| `login_count_win` | jumlah request ke `/login.php` atau `/vulnerabilities/brute` |
| `login_ratio_win` | `login_count_win / req_count_win` |
| `unique_urls_win` | jumlah URL berbeda dalam jendela |
| `gap_prev_s` | jarak detik dari request sebelumnya IP yang sama (3600 untuk request pertama) |

## 3. Analisis kompleksitas

Notasi: n = jumlah baris, L = panjang URL, k = jumlah IP unik, w = jumlah request satu IP
di dalam satu jendela.

### Fitur isi

Tiap URL diproses sekali per URL unik, dengan biaya O(L) (regex berpola sederhana,
dijalankan linear terhadap panjang string). Total O(jumlah panjang semua URL unik), lebih
kecil dari O(jumlah panjang semua URL) karena hasil dipakai ulang lewat `join`.

### Fitur perilaku

| Pendekatan | Waktu | Memori |
|---|---|---|
| Naif: untuk tiap baris, cari semua baris IP yang sama dalam 60 detik terakhir | O(n * w), terburuk O(n^2) | O(n) |
| Dipakai: deque + Counter per IP | O(n) total, O(1) teramortisasi per baris | O(jumlah request dalam jendela, dijumlahkan semua IP) |

Alasannya:

- Setiap request masuk ke deque tepat sekali (`append`, O(1)) dan keluar paling banyak
  sekali (`popleft`, O(1)). Total kerja membuang request di seluruh data paling banyak n.
- Counter (hash map) `url -> jumlah` membuat `unique_urls_win` bisa dibaca dengan
  `len(counter)` tanpa menghitung ulang. Setiap update Counter O(1) rata-rata (terburuk
  teoretis O(n) bila terjadi banyak tabrakan hash, tidak realistis di sini).
- `login_count_win` disimpan sebagai penghitung berjalan, ditambah saat masuk dan dikurangi
  saat keluar, jadi tidak perlu memindai jendela.
- Memori terburuk O(n) jika semua request datang dari satu IP dalam satu jendela (kasus
  flood). Pada data kita persentil 95 `req_count_win` brute force adalah 112, jadi kecil.
- Prasyarat: data harus urut waktu. Pengurutan dilakukan sekali di `clean()` dengan biaya
  O(n log n), dan `add_behavior_features` menolak data yang tidak urut.
- Kekurangan: `dict` keadaan per IP tidak pernah dipangkas (deque kosong tetap tersimpan),
  memori O(k). Untuk mode streaming nanti perlu menghapus IP yang sudah lama tidak aktif.
  Struktur yang sama sudah cocok untuk pemrosesan streaming karena hanya memakai keadaan
  per IP.

Pengukuran: pada data tiruan 80.000 baris dan 500 IP, `add_behavior_features` selesai
dalam sekitar 0,1 detik.

## 4. Temuan pada data

Median per kelompok (hasil `build_features.py`):

| Fitur | lab normal | brute force sintetis |
|---|---|---|
| `req_count_win` | 13 | 52 |
| `login_count_win` | 2 | 52 |
| `login_ratio_win` | 0,176 | 1,0 |
| `unique_urls_win` | 9 | 1 |

Fitur perilaku memisahkan brute force dari trafik normal lab dengan jelas.

Cakupan kata kunci pada serangan CSIC (persentase baris dengan hit > 0): SQL 7,4%,
XSS 5,0%, traversal 0,6%. Tidak ada satu pun baris normal yang terkena (tidak ada false
positive). Jadi aturan kata kunci presisi tinggi tetapi recall rendah. Fitur seperti
`special_ratio` dan `url_len` tetap membedakan serangan (median `special_ratio` 0,091 untuk
serangan vs 0,000 untuk normal).

## 5. Keterbatasan

- IP pada data CSIC adalah nilai pengganti acak, sehingga fitur perilaku tidak bermakna
  untuk baris CSIC (hampir semua `req_count_win` = 1 dan `gap_prev_s` besar). Jika data
  dicampur, model bisa belajar menebak sumber data dari fitur perilaku. Karena itu di
  Tahap 7 dipakai dua jalur: model isi request dilatih dari CSIC, model perilaku dilatih
  dari lab + sintetis.
- Fitur `sql_hits`, `xss_hits`, `traversal_hits` pada dasarnya aturan. Saat membandingkan
  ML dengan detektor rule-based (Tahap 6 dan 7), pengaruh fitur ini perlu diperhatikan.
- Fitur status HTTP tidak dipakai karena tidak ada status >= 400 di data.
- Daftar URL login (`/login.php`, `/vulnerabilities/brute`) khusus lab DVWA.
- Ukuran jendela (60 detik) tetap dan belum dituning.
- IP dan User-Agent bukan fitur ML (hanya IP untuk pengelompokan jendela).