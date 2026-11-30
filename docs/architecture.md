# Arsitektur LogGuard

## Alur data

```mermaid
flowchart LR
    A[Log Nginx] --> B[Parser]
    B --> C[Feature Extractor]
    C --> D[Detector: Rule + ML]
    D --> E[(Database SQLite)]
    E --> F[API FastAPI]
    F --> G[Dashboard React]
```

## Modul

| Modul | Tugas |
|---|---|
| parser | Mengubah baris log mentah menjadi data terstruktur |
| features | Menghitung fitur per request dan per IP (sliding window) |
| detectors | Rule-based, model ML, dan detektor hybrid |
| storage | Menyimpan alert, skor, dan umpan balik |
| api | Menyediakan endpoint untuk dashboard |

## Keputusan tech stack

Python, pandas, scikit-learn, FastAPI, SQLAlchemy, SQLite,
React, Vite, Tailwind, Docker Compose, pytest, GitHub Actions.

## Aturan dependensi

Setiap modul hanya boleh bergantung ke modul sebelumnya dalam alur data.