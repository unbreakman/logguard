# Desain API dan Penyimpanan (Tahap 8)

Dokumen ini adalah rancangan sebelum kode ditulis. Kalau ada yang berubah saat implementasi,
dokumen ini diperbarui.

## Alur data

Unggah log Nginx -> parser -> fitur (isi + perilaku) -> detektor -> simpan alert -> API -> dashboard.
Modul hanya bergantung ke modul sebelumnya: `parser -> features -> detectors -> storage -> api`.

## Keputusan desain

- Database: SQLite lewat SQLAlchemy. Kode tidak memakai fitur khusus SQLite, jadi bisa pindah
  ke PostgreSQL dengan mengganti URL koneksi.
- Yang disimpan hanya alert, bukan seluruh baris log. Log mentah bisa berjuta baris, sedangkan
  alert sedikit dan itulah yang dilihat pengguna. Baris log yang beralarm disimpan di dalam alert.
- Detektor awal: aturan isi request (Tahap 6) dan aturan brute force (ambang 5, rasio 0,9).
  Model ML (Isolation Forest v2) ditambahkan setelah alur dasar jalan, karena perlu disimpan ke file
  dan dimuat saat API start.
- Pemrosesan unggahan berjalan sinkron di MVP (batas ukuran file, mis. 20 MB). Antrean tugas
  di luar scope.
- Autentikasi JWT dengan dua peran: `admin` dan `viewer`. Password disimpan sebagai hash
  (bcrypt), tidak pernah plaintext.

## Tabel

### users
| Kolom | Tipe | Catatan |
| --- | --- | --- |
| id | integer, PK | |
| username | text, unik | |
| password_hash | text | bcrypt |
| role | text | `admin` atau `viewer` |
| created_at | datetime (UTC) | |

### uploads
| Kolom | Tipe | Catatan |
| --- | --- | --- |
| id | integer, PK | |
| filename | text | nama asli file |
| uploaded_by | integer, FK users.id | |
| n_lines | integer | jumlah baris yang berhasil di-parse |
| n_skipped | integer | baris yang gagal di-parse |
| n_alerts | integer | jumlah alert yang dihasilkan |
| created_at | datetime (UTC) | |

### alerts
| Kolom | Tipe | Catatan |
| --- | --- | --- |
| id | integer, PK | |
| upload_id | integer, FK uploads.id | |
| timestamp | datetime (UTC) | waktu baris log |
| ip | text | |
| method | text | |
| url | text | |
| kind | text | `sqli`, `xss`, `traversal`, `scan`, `crlf`, `bruteforce` |
| detector | text | `rule` (nanti `ml`) |
| reason | text | alasan deteksi yang bisa dibaca manusia |
| status | text | `open`, `false_positive`, `confirmed` |
| created_at | datetime (UTC) | |

Indeks: `upload_id`, `ip`, `status`, `timestamp`.

### feedback
| Kolom | Tipe | Catatan |
| --- | --- | --- |
| id | integer, PK | |
| alert_id | integer, FK alerts.id | |
| user_id | integer, FK users.id | |
| verdict | text | `false_positive` atau `confirmed` |
| note | text, boleh kosong | |
| created_at | datetime (UTC) | |

Umpan balik disimpan sebagai riwayat, dan `alerts.status` diperbarui ke verdict terbaru.
Riwayat ini nanti bisa dipakai untuk mengevaluasi aturan (Tahap 9B).

## Endpoint

Awalan `/api/v1`. Semua endpoint selain `/health` dan `/auth/login` butuh token.

| Metode | Path | Peran | Fungsi |
| --- | --- | --- | --- |
| GET | /health | publik | cek server hidup |
| POST | /auth/login | publik | username + password -> token JWT |
| GET | /auth/me | semua | info pengguna saat ini |
| POST | /uploads | admin | unggah file log, jalankan deteksi, simpan alert |
| GET | /uploads | semua | daftar unggahan |
| GET | /alerts | semua | daftar alert (filter: kind, status, ip, upload_id; halaman: limit, offset) |
| GET | /alerts/{id} | semua | detail alert beserta alasan deteksi dan riwayat umpan balik |
| POST | /alerts/{id}/feedback | admin | tandai false_positive atau confirmed |
| GET | /stats | semua | ringkasan: jumlah alert per jenis, per status, IP teratas |

Kode status: 200/201 sukses, 400 input salah, 401 token tidak ada atau salah, 403 peran tidak cukup,
404 tidak ditemukan, 413 file terlalu besar, 422 validasi gagal.

## Keamanan (awal; lengkapnya di Tahap 10)

- Token JWT berumur pendek (mis. 60 menit), rahasia dibaca dari environment variable, bukan dari kode.
- Unggahan dibatasi ukuran dan hanya dibaca sebagai teks; isi log tidak pernah dieksekusi.
- Semua query lewat ORM (tanpa SQL mentah dari input pengguna).
- Pesan error tidak membocorkan detail internal.
- Isi `url` pada alert ditampilkan apa adanya di dashboard, jadi dashboard harus meng-escape
  output (log bisa berisi payload XSS).

## Struktur kode

    src/logguard/storage/   models.py, db.py
    src/logguard/api/       main.py, auth.py, routes/ (uploads, alerts, stats)
    src/logguard/config.py  pengaturan dari environment
    tests/                  test_api_*.py, test_storage.py

## Di luar scope Tahap 8

Antrean tugas, WebSocket real-time, notifikasi email/Telegram, blokir IP, ekspor laporan,
pengelolaan pengguna lewat UI. Semua itu masuk Tahap 9B.


## Status implementasi (akhir Tahap 8)

Semua endpoint di tabel di atas sudah dibuat dan diuji (92 test otomatis lolos), dengan
catatan perubahan dari rancangan awal:

- `GET /stats` ditambahkan di dalam Tahap 8 (semula hanya direncanakan). Jenis dan status
  yang kosong tetap dikembalikan dengan nilai 0.
- Alert brute force dibuat satu per IP per burst (jeda 300 detik), bukan satu per baris,
  supaya satu serangan tidak membanjiri daftar alert.
- Aturan brute force memakai ambang 5 dan rasio 0,9 (hasil Tahap 6), ditulis eksplisit di
  `detectors/pipeline.py`.
- Pembuatan akun lewat skrip `scripts/create_user.py` (belum ada endpoint pendaftaran).
  Password minimal 10 karakter, disimpan sebagai hash argon2.
- Rahasia JWT dibaca dari `LOGGUARD_JWT_SECRET`. Bila kosong, dibuat acak setiap server
  start, sehingga semua token mati saat restart. Untuk deploy wajib diisi.

### Belum ada (disengaja)

- **Model ML belum dipasang di API.** Detektor yang aktif hanya aturan (isi request dan brute
  force). Hibrida aturan + Isolation Forest dari Tahap 7 belum dipakai karena modelnya
  belum disimpan ke file (joblib) dan belum diuji pada log nyata. Kolom `alerts.detector`
  sudah disiapkan untuk nilai `ml`.
- Aturan scan dan CRLF dibuat dari contoh CSIC yang sama dengan evaluasinya, jadi angka
  recall di `docs/rule-baseline.md` optimistis. Ini berlaku juga untuk alert yang dihasilkan API.
- Tidak ada pembatasan percobaan login (rate limiting) dan tidak ada refresh token.
  Keduanya masuk Tahap 10 (pengamanan aplikasi).
- Pemrosesan unggahan sinkron; file besar membuat request menunggu.

## Cara menjalankan (lokal)

```powershell
.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "src"
python scripts\create_user.py <username> admin     # sekali saja, untuk akun pertama
uvicorn logguard.api.main:app --reload
```

Dokumentasi interaktif ada di `http://127.0.0.1:8000/docs`. Variabel lingkungan
(awalan `LOGGUARD_`): `DATABASE_URL`, `JWT_SECRET`, `JWT_EXPIRE_MINUTES`, `MAX_UPLOAD_MB`.