# Panduan Detail Pengambilan Screenshot Laporan
**Proyek:** ProprePas (Sistem Laundry Sepatu)  
**URL Aplikasi:** `http://localhost:8000`  
**Kredensial:**
- **Admin:** `admin` / `admin1234`
- **User (Staf):** `staf` / `staf1234`

Dokumen ini disusun berdasarkan bagian **L. SCREENSHOT WAJIB** pada `Instruksi Tugas_Secure_Containerized_Application.pdf`.

---

## 1. Source Code Aplikasi
- **Tujuan:** Menunjukkan struktur proyek dan kode utama aplikasi Flask.
- **Yang harus dilakukan:**
  1. Buka VS Code dengan folder proyek `ProprePas`.
  2. Pastikan panel **Explorer** di sebelah kiri terlihat jelas menampilkan struktur file (`app.py`, `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `requirements.txt`, `templates/`, `static/`).
  3. Buka file `app.py` (misalnya bagian route utama/dashboard atau konfigurasi database).
- **Yang harus terlihat di screenshot:** Tree folder proyek di kiri + isi kode `app.py` di editor.

---

## 2. Dockerfile
- **Tujuan:** Menunjukkan konfigurasi containerization dan security container dasar.
- **Yang harus dilakukan:**
  1. Buka file `Dockerfile` di VS Code.
  2. Pastikan instruksi penting terlihat: `FROM python:3.13-slim`, `WORKDIR /app`, `RUN groupadd ... useradd ...` (non-root user), `COPY`, `EXPOSE 5000`, `USER app`, `CMD`.
- **Yang harus terlihat di screenshot:** Seluruh isi `Dockerfile` (atau bagian utama yang menampilkan base image minimal & non-root user).

---

## 3. Proses `docker build`
- **Tujuan:** Menunjukkan proses membangun Docker Image dari `Dockerfile`.
- **Yang harus dilakukan:**
  1. Buka terminal (PowerShell / VS Code Terminal) di folder `ProprePas`.
  2. Jalankan perintah:
     ```powershell
     docker compose build --no-cache
     ```
     *(atau `docker build -t proprepas .`)*
- **Yang harus terlihat di screenshot:** Perintah yang dijalankan, tahapan build (`#1` s/d selesai), dan status sukses (`Image proprepas Built` / `naming to docker.io/library/proprepas:latest done`).

---

## 4. Hasil `docker images`
- **Tujuan:** Membuktikan Docker Image `proprepas` sudah terbentuk.
- **Yang harus dilakukan:**
  1. Di terminal, jalankan:
     ```powershell
     docker images proprepas
     ```
- **Yang harus terlihat di screenshot:** Tabel output yang menampilkan `REPOSITORY` (`proprepas`), `TAG` (`latest`), `IMAGE ID`, `CREATED`, dan `SIZE`.

---

## 5. Hasil `docker ps`
- **Tujuan:** Membuktikan container `proprepas` sedang berjalan (`Up`) dan port mapping aktif.
- **Yang harus dilakukan:**
  1. Pastikan container berjalan (`docker compose up -d`).
  2. Di terminal, jalankan:
     ```powershell
     docker ps
     ```
- **Yang harus terlihat di screenshot:** Tabel output dengan `NAMES` = `proprepas`, `STATUS` = `Up ...`, dan `PORTS` = `0.0.0.0:8000->5000/tcp`.

---

## 6. Aplikasi Berjalan Melalui Browser
- **Tujuan:** Membuktikan aplikasi dapat diakses melalui browser dari container.
- **Yang harus dilakukan:**
  1. Buka browser dan akses `http://localhost:8000`.
  2. Pastikan halaman landing page **ProprePas** tampil utuh.
- **Yang harus terlihat di screenshot:** Address bar `localhost:8000` dan tampilan halaman utama/landing page ProprePas.

---

## 7. Halaman Login
- **Tujuan:** Menunjukkan mekanisme Authentication (form login).
- **Yang harus dilakukan:**
  1. Klik tombol **MASUK** / **MASUK SISTEM** atau buka `http://localhost:8000/login`.
- **Yang harus terlihat di screenshot:** Address bar `localhost:8000/login` dan form input Username & Password.

---

## 8. Login Berhasil
- **Tujuan:** Membuktikan autentikasi berhasil dengan kredensial yang valid.
- **Yang harus dilakukan:**
  1. Pada halaman `/login`, masukkan username `admin` dan password `admin1234`.
  2. Klik tombol **Masuk**.
- **Yang harus terlihat di screenshot:** Halaman Dashboard setelah login berhasil (menampilkan ringkasan data/transaksi dan menu navigasi Admin).

---

## 9. Login Gagal
- **Tujuan:** Membuktikan sistem menolak kredensial yang salah (Test 2 — Password salah).
- **Yang harus dilakukan:**
  1. Logout terlebih dahulu, lalu buka `http://localhost:8000/login`.
  2. Masukkan username `admin` dan password yang salah (misal: `salah123`).
  3. Klik tombol **Masuk**.
- **Yang harus terlihat di screenshot:** Halaman `/login` dengan pesan error bahwa username/password salah.

---

## 10. Authorization / RBAC
- **Tujuan:** Menunjukkan perbedaan hak akses antara role **ADMIN** dan **USER (`staf`)**.
- **Yang harus dilakukan (ambil 2 screenshot atau gabungkan berdampingan):**
  1. **Screenshot 10a (Role ADMIN):** Login sebagai `admin`, buka halaman **Transaksi** (`/orders`) atau **Pelanggan** (`/customers`). Terlihat tombol aksi lengkap (**Tambah / Ubah / Hapus**).
  2. **Screenshot 10b (Role USER):** Logout, lalu login sebagai `staf` (`staf1234`), buka halaman **Transaksi** (`/orders`). Terlihat bahwa `staf` hanya memiliki akses lihat data (read-only), tanpa tombol tambah/ubah/hapus Admin.
- **Yang harus terlihat di screenshot:** Perbedaan tampilan menu/tombol antara akun `admin` dan `staf`.

---

## 11. Akses yang Ditolak (Access Denied)
- **Tujuan:** Membuktikan user biasa (`staf`) tidak bisa mengakses halaman/fitur Admin (Test 3).
- **Yang harus dilakukan:**
  1. Dalam kondisi login sebagai **`staf`**, ketik langsung URL halaman admin di address bar browser, misalnya:
     - `http://localhost:8000/orders/new` atau
     - `http://localhost:8000/admin` (atau route admin lainnya seperti `/audit`)
  2. Tekan Enter.
- **Yang harus terlihat di screenshot:** Address bar URL admin yang diakses oleh `staf` dan respons **403 Forbidden / Akses Ditolak** dari aplikasi.

---

## 12. Konfigurasi Security Container
- **Tujuan:** Menunjukkan implementasi keamanan container (non-root user, read-only filesystem, drop capabilities, secret management via `.env`).
- **Yang harus dilakukan (ambil 1–2 screenshot):**
  1. **Dari `docker-compose.yml` & `.env.example`:** Buka `docker-compose.yml` di VS Code yang menampilkan `env_file: .env`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`.
  2. **Verifikasi langsung di container (opsional, sangat bagus untuk nilai plus):** Jalankan di terminal:
     ```powershell
     docker exec proprepas id
     ```
     Output akan menunjukkan `uid=...(app) gid=...(app)` (bukan `root`).
- **Yang harus terlihat di screenshot:** Konfigurasi hardening di `docker-compose.yml` dan/atau hasil `docker exec proprepas id`.

---

## 13. Security Assessment Matrix
- **Tujuan:** Dokumentasi tabel identifikasi risiko dan kontrol keamanan (Bagian H di PDF tugas).
- **Yang harus dilakukan:**
  1. Buat tabel Security Audit Matrix di laporan (minimal 5 baris: User account, Database, Source code, Container, API/Endpoint) beserta Asset, Threat, Vulnerability, Risk, Security Control, dan Status (`Fixed`).
  2. Screenshot tabel tersebut dari dokumen laporan atau file markdown/spreadsheet.
- **Yang harus terlihat di screenshot:** Tabel Security Assessment Matrix yang lengkap dan terbaca jelas.

---

## 14. Hasil Security Testing
- **Tujuan:** Membuktikan hasil pengujian keamanan berjalan sesuai harapan (Test 1–5 di PDF tugas + unit test).
- **Yang harus dilakukan:**
  1. Jalankan unit test di **terminal lokal** (bukan di dalam container, karena folder `tests/` dikecualikan oleh `.dockerignore` dan `pytest` tidak di-install di image):
     ```powershell
     python -m unittest discover -s tests -v
     ```
  2. Dan/atau jalankan verifikasi keamanan container langsung dari terminal:
     ```powershell
     docker exec proprepas id
     ```
- **Yang harus terlihat di screenshot:** Output terminal hasil pengujian (`OK` / `PASSED`) dan/atau hasil `docker exec proprepas id` yang menunjukkan container berjalan sebagai user non-root (`app`).

