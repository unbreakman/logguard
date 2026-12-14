# Hasil Modeling ML (Tahap 7)

Dokumen ini merangkum hasil model ML dan perbandingannya dengan baseline aturan (Tahap 6).
Ada dua jalur model yang terpisah karena data dan fiturnya memang berbeda.

## Setup evaluasi

- Pembagian data memakai grup, bukan acak per baris. Jalur konten dikelompokkan per `url`, jalur perilaku per `ip`, jadi tidak ada URL atau IP yang muncul di data latih dan uji sekaligus.
- Seed 42, porsi uji 30%.
- IP dan User-Agent tidak dipakai sebagai fitur.
- Isolation Forest dilatih hanya pada data normal. Ambangnya adalah persentil ke-99 skor data normal latih.
- Random Forest: 200 pohon, `min_samples_leaf=2`, `class_weight=balanced`.

## Jalur 1: konten (CSIC, uji 10.823 baris)

Kolom `FP_lab` adalah persentase false positive pada 28.485 baris trafik normal lab.

| Model | Precision | Recall | F1 | FP_lab |
| --- | --- | --- | --- | --- |
| Aturan | 1,000 | 0,360 | 0,530 | 0% |
| Isolation Forest (semua fitur) | 0,921 | 0,222 | 0,358 | - |
| Random Forest (semua fitur) | 0,684 | 0,839 | 0,753 | 100% |
| Isolation Forest (agnostik v1) | 0,833 | 0,079 | 0,145 | - |
| Random Forest (agnostik v1) | 0,754 | 0,667 | 0,708 | 6,1% |
| Isolation Forest (agnostik v2) | 0,946 | 0,295 | 0,449 | 0% |
| Random Forest (agnostik v2) | 0,668 | 0,537 | 0,596 | 6,1% |
| **Hibrida: aturan OR Isolation Forest v2** | **0,966** | **0,482** | **0,643** | **0%** |

Temuan utama:

1. Random Forest dengan semua fitur terlihat bagus di CSIC tetapi salah menandai 100% trafik normal lab. Ia belajar ciri khas CSIC (`digit_ratio`, `url_len`, `path_len`), bukan ciri serangan.
2. Fitur agnostik (berbasis nilai parameter, bukan panjang atau bentuk URL) menurunkan false positive, tetapi Random Forest masih 6,1%.
3. Sisa false positive berasal dari URL lab seperti `/vulnerabilities/xss_r?name=Joko`, `/vulnerabilities/sqli/?id=N&Submit=Submit` dan `/vulnerabilities/brute/?username=...`. Penyebabnya bias dataset: CSIC difilter hanya GET, sehingga trafik normal CSIC hampir tidak punya query string, dan model belajar "ada parameter = serangan".
4. Pilihan akhir untuk jalur konten adalah hibrida aturan OR Isolation Forest v2. Recall naik dari 0,360 ke 0,482 tanpa false alarm di trafik normal lab. Aturan OR Random Forest (ambang 0,7) punya F1 lebih tinggi (0,692) tetapi 2% false alarm di lab, jadi tidak dipilih.

## Jalur 2: perilaku (lab + sintetis, uji 11.366 baris, 17 IP penyerang)

| Model | Fitur | Precision | Recall | F1 | IP penyerang terdeteksi | IP normal ditandai |
| --- | --- | --- | --- | --- | --- | --- |
| Aturan (5, 0,9) | - | 1,000 | 0,961 | 0,980 | 100% | 0% |
| Isolation Forest q=0,99 | semua | 0,959 | 0,785 | 0,864 | 82,4% | 97,8% |
| Isolation Forest q=0,999 | semua | 0,167 | 0,000 | 0,001 | 5,9% | 11,1% |
| Random Forest | semua | 0,982 | 0,999 | 0,990 | 100% | 100% |
| Isolation Forest q=0,99 | tanpa login | 0,725 | 0,105 | 0,183 | 23,5% | 100% |
| Random Forest | tanpa login | 0,970 | 0,997 | 0,983 | 100% | 100% |

Catatan: kolom IP di tabel ini dihitung dari IP yang punya setidaknya satu baris beralarm (K=1).

### Agregasi alarm per IP

Satu IP ditandai bila punya minimal K baris beralarm.

| Model | K=1 | K=3 | K=5 | K=10 | K=20 |
| --- | --- | --- | --- | --- | --- |
| Random Forest (semua) | 100 / 100 | 100 / 0 | 100 / 0 | 100 / 0 | 100 / 0 |
| Random Forest (tanpa login) | 100 / 100 | 100 / 22,2 | 100 / 4,4 | 100 / 0 | 100 / 0 |
| Isolation Forest q=0,99 | 82,4 / 97,8 | 82,4 / 17,8 | 82,4 / 0 | 82,4 / 0 | 82,4 / 0 |

Format sel: % IP penyerang terdeteksi / % IP normal ditandai.

Temuan utama:

1. Per baris, Random Forest hampir sempurna, tetapi jika alarm per baris langsung dijadikan peringatan, semua IP normal ikut ditandai. Agregasi per IP (K ≥ 3) menghilangkan false positive tanpa mengurangi deteksi penyerang.
2. Tanpa fitur login, Random Forest masih mendeteksi 100% penyerang (K ≥ 10, 0% IP normal salah), jadi model tidak hanya mengandalkan hitungan login.
3. Aturan sederhana (threshold 5, rasio 0,9) setara dengan Random Forest pada data ini. Keunggulan ML yang nyata baru terlihat jika pola serangan lebih beragam.

## Keterbatasan

- Brute force berasal dari data sintetis. Hasil jalur perilaku hanya valid sebagai "diuji pada data sintetis", dan angka sempurna sebagian mencerminkan pola yang dibuat sendiri.
- Hanya ada 17 IP penyerang di data uji, jadi persentase IP kasar (1 IP = 5,9 poin persentase).
- Nilai K pada agregasi dipilih dengan melihat data uji, sehingga hasilnya optimistis. Untuk produk, K perlu dipilih di data validasi terpisah.
- CSIC hanya GET dan memakai IP, waktu, dan status placeholder, jadi hanya dipakai untuk fitur konten.
- Bias "ada parameter = serangan" pada jalur konten adalah temuan dataset, bukan bug model.
- Trafik normal lab hanya punya 31 URL unik, sehingga FP_lab 0% belum membuktikan kinerja di trafik nyata yang lebih beragam.

## Reproduksi

```
$env:PYTHONPATH = "src"
python scripts\train_content.py
python scripts\hybrid_content.py
python scripts\train_behavior.py
python scripts\aggregate_behavior.py
```