# Scope Proyek LogGuard

## Problem statement

Admin web server kecil sering tidak punya alat untuk membaca ribuan baris log
dan mengenali serangan. LogGuard membaca access log Nginx, mendeteksi serangan
lewat kombinasi rule dan machine learning, lalu menampilkannya di dashboard
yang mudah dipahami.

## Tujuan

- Mendeteksi 4 jenis serangan dari access log Nginx dengan precision dan recall yang terukur.
- Menyediakan dashboard web lengkap dengan login, detail alert, dan notifikasi.
- Membandingkan detektor rule-based, ML, dan hybrid secara jujur.

## Fitur MVP (wajib selesai)

- Parser log Nginx (format combined).
- Deteksi: brute force login, SQL injection, XSS, dan path traversal/scanning.
- Detektor rule-based, model ML, dan hybrid.
- API (FastAPI) dan penyimpanan hasil di database.
- Dashboard dasar: ringkasan, tren, jenis serangan, tabel alert.

## Fitur produk (setelah MVP jalan)

- Login dan peran admin/viewer.
- Halaman detail alert beserta alasan deteksi.
- Tandai false positive, blokir IP, ekspor laporan.
- Notifikasi email atau Telegram.
- Deploy online dengan akun demo.

## Di luar scope

- Deteksi real-time berskala besar.
- Pemblokiran otomatis di firewall sungguhan.
- Format log selain Nginx dan jenis serangan di luar 4 di atas.
- Aplikasi mobile.

## Definisi selesai

Sistem bisa dijalankan dengan `docker-compose up`, mendeteksi 4 jenis serangan
pada dataset uji, punya laporan perbandingan model, dan terdokumentasi di GitHub.

## Catatan etika

Simulasi serangan hanya dilakukan di lab lokal milik sendiri.