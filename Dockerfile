# ---- Dockerfile ProprePas ----
# FROM: image dasar yang minimal (slim) -> permukaan serangan lebih kecil
FROM python:3.13-slim

# Env: jangan buat file .pyc, log langsung tampil
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/data/proprepas.db

# WORKDIR: folder kerja di dalam container
WORKDIR /app

# Security: buat user biasa (non-root) + folder data milik user tsb
RUN groupadd --system app && useradd --system --gid app --no-create-home --shell /usr/sbin/nologin app \
    && mkdir /data && chown app:app /data

# COPY requirements dulu supaya layer cache dependency bisa dipakai ulang
COPY requirements.txt .
# RUN: pasang dependency (tanpa cache pip -> image lebih kecil)
RUN pip install --no-cache-dir -r requirements.txt

# COPY: salin source code (file sensitif dikecualikan lewat .dockerignore)
COPY --chown=app:app . .

# Security: jalankan sebagai non-root
USER app

# Data SQLite disimpan di volume, bukan di layer image
VOLUME ["/data"]

# EXPOSE: dokumentasi port aplikasi
EXPOSE 5000

# Cek kesehatan aplikasi
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=2).status==200 else 1)"

# CMD: perintah yang dijalankan saat container start
# SECRET_KEY, ADMIN_PASSWORD, USER_PASSWORD TIDAK ada di sini -> diberikan saat `docker run --env-file .env`
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "app:app"]
