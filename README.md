# ProprePas — Sistem Laundry Sepatu

Tugas **Secure Containerized Application** · Tema: **Sistem Laundry** (pelanggan, layanan, transaksi).
Stack: Python/Flask · SQLite · Docker · palet *Urban Street* (Carbon Black `#222222`, Off White `#EDEBE5`, Burnt Orange `#C84B36`, Concrete Grey `#777B79`).

## Fitur
- Halaman utama (landing) + halaman **Login**
- **Dashboard**: ringkasan pelanggan, layanan, status pengerjaan, transaksi terbaru
- 3 fitur utama dengan CRUD: **Pelanggan**, **Layanan**, **Transaksi** (+ filter status)
- **Panel Admin**: manajemen akun/role, audit log, status keamanan (menampilkan UID proses container)
- RBAC: `admin` = Create/Read/Update/Delete, `user` = Read saja

## Cara menjalankan (Docker)
```bash
cp .env.example .env          # Windows: copy .env.example .env
# isi SECRET_KEY, ADMIN_PASSWORD, USER_PASSWORD di .env
#   SECRET_KEY: python -c "import secrets; print(secrets.token_hex(32))"

docker build -t proprepas .
docker run -d --name proprepas -p 5000:5000 --env-file .env -v proprepas-data:/data proprepas
docker images
docker ps
```
Buka http://localhost:5000 — login dengan username/password yang kamu isi di `.env`
(default username: `admin` dan `staf`).

Alternatif: `docker compose up -d --build` (sudah memakai read-only filesystem, `cap_drop: ALL`, `no-new-privileges`).

## Cara menjalankan tanpa Docker (VS Code)
```bash
pip install -r requirements.txt
# set env var SECRET_KEY, ADMIN_PASSWORD, USER_PASSWORD (min. 8 karakter), lalu:
python app.py          # http://127.0.0.1:5000
```

## Alur
`Source Code → Dockerfile → Docker Image → Docker Container → Web Application`

## Security Assessment (temuan awal)
| No | Temuan | Risiko |
|----|--------|--------|
| 1 | Tidak ada authentication | User tidak teridentifikasi |
| 2 | Semua user punya akses sama | Excessive privilege |
| 3 | Password/secret ditulis di source code | Credential leakage |
| 4 | Container berjalan sebagai root | Privilege escalation |
| 5 | File database bisa diakses/ikut ter-copy ke image | Unauthorized access |

## Security Audit Matrix
| No | Asset | Threat | Vulnerability | Risk | Security Control | Status |
|----|-------|--------|---------------|------|------------------|--------|
| 1 | Akun user | Credential theft / brute force | Password lemah, login tak dibatasi | High | Hash password (scrypt), kebijakan min. 8 karakter, lockout 5x gagal/5 menit | Fixed |
| 2 | Data pelanggan & transaksi | Unauthorized access/modification | Tidak ada otorisasi | High | RBAC di server (`admin_required`), user hanya Read | Fixed |
| 3 | Source code & image | Secret leakage | Password hard-code | High | Secret via environment variable, `.env` di `.dockerignore`/`.gitignore` | Fixed |
| 4 | Container | Privilege escalation | Proses berjalan sebagai root | Medium | `USER app` (non-root), `no-new-privileges`, `cap_drop: ALL` | Fixed |
| 5 | Form/endpoint POST | CSRF / operasi tanpa izin | Tidak ada token anti-CSRF | High | CSRF token wajib di semua POST | Fixed |
| 6 | Database | SQL Injection | Query dirangkai string | High | Query terparameter (`?`), validasi input | Fixed |
| 7 | Halaman web | XSS / clickjacking | Output tak di-escape, tanpa header | Medium | Jinja autoescape, CSP, `X-Frame-Options`, `nosniff` | Fixed |
| 8 | Aktivitas sistem | Penyalahgunaan tak terdeteksi | Tidak ada log | Medium | Audit log (login, gagal, akses ditolak, perubahan data) | Fixed |

## Pengujian keamanan
Otomatis (16 test): `python tests/test_security.py`

| Test | Skenario | Hasil yang diharapkan | Cara bukti |
|------|----------|-----------------------|------------|
| 1 | Login username & password benar | Masuk ke dashboard | Screenshot dashboard / `test1_login_berhasil` |
| 2 | Password salah | Ditolak, pesan "Username atau password salah" | Screenshot / `test2_*` |
| 3 | `staf` (USER) buka `/admin` | **403 ACCESS DENIED** | Screenshot / `test3_*` |
| 4 | Cari credential di source code | Tidak ada; hanya `os.environ` | `test4_*`, `grep -rn "password" app.py` |
| 5 | Cek user container | Bukan root | `docker exec proprepas id` → `uid=999(app)`; panel Admin → "Bukan root: Ya" |

Perintah bukti container untuk screenshot:
```bash
docker exec proprepas id
docker exec proprepas whoami
docker inspect --format '{{.Config.User}}' proprepas
docker history proprepas        # tidak ada secret di layer
```

## Zero Trust (ringkas)
`User → Authentication → Authorization → Least Privilege → Application → Database`
- **Authentication**: setiap akses halaman data wajib login.
- **Authorization**: role dicek di server pada setiap request, dibaca ulang dari database (bukan dari cookie).
- **Least privilege**: user = Read; admin = kelola data; container non-root tanpa capability.
- **Verification**: CSRF token, validasi input, harga dihitung server, sesi berakhir 30 menit.
- **Monitoring/logging**: audit log semua login, penolakan akses, dan perubahan data.

## Struktur
```
proprepas/
├── app.py · requirements.txt · Dockerfile · .dockerignore · docker-compose.yml
├── .env.example      (template, tanpa nilai rahasia)
├── templates/ · static/ (css, js, img/logo)
└── tests/test_security.py
```
Tambahkan folder `screenshots/` untuk bukti laporan.
