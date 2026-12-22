"""ProprePas - Sistem Laundry Sepatu.

Aplikasi Flask sederhana dengan fokus keamanan dasar:
  * Authentication  : login username/password (hash, bukan plaintext)
  * Authorization   : RBAC 2 role (admin, user) dicek di SERVER pada setiap route
  * Least privilege : user hanya boleh membaca data, admin mengelola data
  * Secret mgmt     : SECRET_KEY & password awal dibaca dari environment variable
  * Hardening       : CSRF token, query terparameter, security header, audit log
"""
import os
import re
import secrets
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WIB = timezone(timedelta(hours=7))
STATUSES = ["Diterima", "Dicuci", "Selesai", "Diambil"]
ROLES = ["admin", "user"]
MAX_FAILED_LOGINS = 5          # percobaan gagal ...
LOCKOUT_MINUTES = 5            # ... dalam jangka waktu ini -> sementara diblokir


# --------------------------------------------------------------------------
# Konfigurasi & secret management (TIDAK ada kredensial yang ditulis di sini)
# --------------------------------------------------------------------------
def require_env(name: str, min_len: int = 1) -> str:
    value = os.environ.get(name, "")
    if len(value) < min_len:
        sys.exit(
            f"[ProprePas] Environment variable {name} belum diset"
            f"{' (minimal ' + str(min_len) + ' karakter)' if min_len > 1 else ''}. "
            "Salin .env.example menjadi .env lalu isi nilainya."
        )
    return value


app = Flask(__name__)
app.config.update(
    SECRET_KEY=require_env("SECRET_KEY", 16),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)
DATABASE = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "data", "proprepas.db"))


# --------------------------------------------------------------------------
# Database (SQLite, selalu memakai query terparameter -> anti SQL injection)
# --------------------------------------------------------------------------
def now() -> str:
    return datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','user')),
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS customers(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  address TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS services(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  price INTEGER NOT NULL CHECK(price >= 0),
  est_days INTEGER NOT NULL DEFAULT 2 CHECK(est_days BETWEEN 1 AND 30),
  description TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE NOT NULL,
  customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE RESTRICT,
  service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE RESTRICT,
  qty INTEGER NOT NULL CHECK(qty BETWEEN 1 AND 50),
  unit_price INTEGER NOT NULL,
  total INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'Diterima',
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, username TEXT, action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '', ip TEXT);
CREATE TABLE IF NOT EXISTS login_attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL, ip TEXT, ts TEXT NOT NULL, success INTEGER NOT NULL);
"""

DEMO_SERVICES = [
    ("Cuci Reguler", 35000, 3, "Cuci tangan menyeluruh bagian upper, midsole, dan sol luar."),
    ("Deep Clean", 55000, 3, "Pembersihan mendalam, termasuk insole dan tali, untuk noda membandel."),
    ("Fast Clean", 50000, 1, "Selesai dalam 1 hari untuk kamu yang butuh cepat."),
    ("Unyellowing", 75000, 4, "Mengembalikan midsole karet yang menguning agar kembali cerah."),
    ("Suede & Nubuck Care", 65000, 4, "Perawatan khusus bahan suede dan nubuck tanpa merusak serat."),
]
DEMO_CUSTOMERS = [
    ("Rizky Pratama", "081234560001", "Jl. Melati No. 12"),
    ("Dinda Aulia", "081234560002", "Perum Griya Asri Blok C3"),
    ("Bagas Saputra", "081234560003", "Jl. Merdeka No. 45"),
]


def init_db() -> None:
    """Buat tabel, user awal (password dari ENV) dan data contoh bila kosong."""
    os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)

    seeds = [
        (os.environ.get("ADMIN_USERNAME", "admin"), require_env("ADMIN_PASSWORD", 8), "admin"),
        (os.environ.get("USER_USERNAME", "staf"), require_env("USER_PASSWORD", 8), "user"),
    ]
    for username, password, role in seeds:
        exists = db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        if not exists:
            db.execute(
                "INSERT INTO users(username, password_hash, role, created_at) VALUES(?,?,?,?)",
                (username, generate_password_hash(password), role, now()),
            )
    if db.execute("SELECT COUNT(*) FROM services").fetchone()[0] == 0:
        db.executemany(
            "INSERT INTO services(name, price, est_days, description) VALUES(?,?,?,?)", DEMO_SERVICES)
    if db.execute("SELECT COUNT(*) FROM customers").fetchone()[0] == 0:
        db.executemany(
            "INSERT INTO customers(name, phone, address, created_at) VALUES(?,?,?,?)",
            [(n, p, a, now()) for n, p, a in DEMO_CUSTOMERS])
        svc = {r["name"]: r for r in db.execute("SELECT * FROM services")}
        cus = [r["id"] for r in db.execute("SELECT id FROM customers ORDER BY id")]
        demo_orders = [(cus[0], "Deep Clean", 2, "Dicuci"), (cus[1], "Cuci Reguler", 1, "Diterima"),
                       (cus[2], "Unyellowing", 1, "Selesai")]
        for cid, sname, qty, status in demo_orders:
            s = svc[sname]
            db.execute(
                "INSERT INTO orders(code, customer_id, service_id, qty, unit_price, total, status,"
                " note, created_at, created_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (new_code(), cid, s["id"], qty, s["price"], qty * s["price"], status, "",
                 now(), "sistem"))
    db.commit()
    db.close()


def new_code() -> str:
    return f"PP-{datetime.now(WIB):%y%m%d}-{secrets.token_hex(2).upper()}"


# --------------------------------------------------------------------------
# Audit log (monitoring/logging - bagian dari Zero Trust)
# --------------------------------------------------------------------------
def audit(action: str, detail: str = "", username: str | None = None) -> None:
    if username is None:
        username = g.user["username"] if g.get("user") else "-"
    get_db().execute(
        "INSERT INTO audit_log(ts, username, action, detail, ip) VALUES(?,?,?,?,?)",
        (now(), username, action, detail[:300], request.remote_addr))
    get_db().commit()


# --------------------------------------------------------------------------
# Authentication, Authorization (RBAC), CSRF
# --------------------------------------------------------------------------
@app.before_request
def load_user_and_check_csrf():
    # Verifikasi ulang identitas pada SETIAP request (never trust, always verify):
    # role dibaca dari database, bukan dari cookie.
    g.user = None
    uid = session.get("uid")
    if uid is not None:
        g.user = get_db().execute("SELECT id, username, role FROM users WHERE id = ?", (uid,)).fetchone()
        if g.user is None:
            session.clear()
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not secrets.compare_digest(sent, session["csrf"]):
            abort(400)


@app.context_processor
def inject_globals():
    return {"csrf_token": session.get("csrf", ""), "current_user": g.get("user"), "STATUSES": STATUSES}


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; "
        "style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
        "script-src 'self'; frame-ancestors 'none'; form-action 'self'")
    if request.endpoint not in (None, "static", "healthz"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if g.user is None:
            flash("Silakan login terlebih dahulu.", "info")
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


def admin_required(view):
    """Hanya role admin. User biasa -> 403 ACCESS DENIED (dicatat di audit log)."""
    @wraps(view)
    @login_required
    def wrapped(*a, **kw):
        if g.user["role"] != "admin":
            audit("ACCESS_DENIED", f"{request.method} {request.path}")
            abort(403)
        return view(*a, **kw)
    return wrapped


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403, title="ACCESS DENIED",
                           msg="Akun kamu tidak punya izin untuk membuka halaman atau aksi ini. "
                               "Fitur ini khusus Admin."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, title="TIDAK DITEMUKAN",
                           msg="Halaman yang kamu cari tidak ada."), 404


@app.errorhandler(400)
def bad_request(_e):
    return render_template("error.html", code=400, title="PERMINTAAN DITOLAK",
                           msg="Permintaan tidak valid atau sesi sudah kedaluwarsa. Muat ulang halaman lalu coba lagi."), 400


@app.template_filter("rupiah")
def rupiah(n):
    return "Rp " + f"{int(n):,}".replace(",", ".")


@app.template_filter("tgl")
def tgl(s):
    try:
        return datetime.strptime(s, "%Y-%m-%d %H:%M:%S").strftime("%d %b %Y, %H:%M")
    except (TypeError, ValueError):
        return s


# --------------------------------------------------------------------------
# Halaman publik
# --------------------------------------------------------------------------
@app.get("/")
def home():
    services = get_db().execute("SELECT * FROM services ORDER BY price").fetchall()
    return render_template("landing.html", services=services)


@app.get("/healthz")
def healthz():
    return "ok", 200, {"Content-Type": "text/plain"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:50]
        password = request.form.get("password", "")[:200]
        db = get_db()
        since = (datetime.now(WIB) - timedelta(minutes=LOCKOUT_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
        failed = db.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE username=? AND ip=? AND success=0 AND ts>=?",
            (username, request.remote_addr, since)).fetchone()[0]
        if failed >= MAX_FAILED_LOGINS:
            audit("LOGIN_BLOCKED", "terlalu banyak percobaan", username)
            flash(f"Terlalu banyak percobaan gagal. Coba lagi dalam {LOCKOUT_MINUTES} menit.", "error")
            return render_template("login.html"), 429
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        # Pesan error sama untuk user tak dikenal/password salah (anti user enumeration)
        ok = check_password_hash(user["password_hash"] if user else generate_password_hash("x"), password)
        ok = ok and user is not None
        db.execute("INSERT INTO login_attempts(username, ip, ts, success) VALUES(?,?,?,?)",
                   (username, request.remote_addr, now(), int(ok)))
        db.commit()
        if not ok:
            audit("LOGIN_FAILED", "username/password salah", username)
            flash("Username atau password salah.", "error")
            return render_template("login.html"), 401
        session.clear()                      # cegah session fixation
        session["uid"] = user["id"]
        session["csrf"] = secrets.token_hex(16)
        session.permanent = True
        g.user = user
        audit("LOGIN_OK", f"role={user['role']}", username)
        flash(f"Selamat datang, {user['username']}!", "success")
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    audit("LOGOUT")
    session.clear()
    flash("Kamu sudah keluar.", "info")
    return redirect(url_for("home"))


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------
@app.get("/dashboard")
@login_required
def dashboard():
    db = get_db()
    stats = {
        "customers": db.execute("SELECT COUNT(*) FROM customers").fetchone()[0],
        "services": db.execute("SELECT COUNT(*) FROM services").fetchone()[0],
        "active": db.execute("SELECT COUNT(*) FROM orders WHERE status IN ('Diterima','Dicuci')").fetchone()[0],
        "revenue": db.execute("SELECT COALESCE(SUM(total),0) FROM orders").fetchone()[0],
    }
    by_status = {s: 0 for s in STATUSES}
    for r in db.execute("SELECT status, COUNT(*) c FROM orders GROUP BY status"):
        by_status[r["status"]] = r["c"]
    recent = db.execute(
        "SELECT o.*, c.name AS customer, s.name AS service FROM orders o "
        "JOIN customers c ON c.id=o.customer_id JOIN services s ON s.id=o.service_id "
        "ORDER BY o.id DESC LIMIT 6").fetchall()
    return render_template("dashboard.html", stats=stats, by_status=by_status, recent=recent)


# --------------------------------------------------------------------------
# Validasi input
# --------------------------------------------------------------------------
PHONE_RE = re.compile(r"^[0-9+\- ]{8,16}$")


def clean(field: str, max_len: int) -> str:
    return request.form.get(field, "").strip()[:max_len]


def to_int(field: str, lo: int, hi: int):
    try:
        v = int(request.form.get(field, ""))
    except ValueError:
        return None
    return v if lo <= v <= hi else None


# --------------------------------------------------------------------------
# Pelanggan  (Read: semua role | Create/Update/Delete: admin)
# --------------------------------------------------------------------------
@app.get("/customers")
@login_required
def customers():
    rows = get_db().execute(
        "SELECT c.*, (SELECT COUNT(*) FROM orders o WHERE o.customer_id=c.id) AS n_orders "
        "FROM customers c ORDER BY c.id DESC").fetchall()
    return render_template("customers.html", rows=rows)


def customer_form(row=None, errors=None):
    v = row or {}
    return render_template("form.html", title="Edit Pelanggan" if row else "Tambah Pelanggan",
                           back=url_for("customers"), errors=errors or [],
                           fields=[
                               {"name": "name", "label": "Nama", "value": v.get("name", ""), "max": 80},
                               {"name": "phone", "label": "No. HP / WhatsApp", "value": v.get("phone", ""), "max": 16},
                               {"name": "address", "label": "Alamat", "value": v.get("address", ""), "max": 200, "required": False},
                           ])


def read_customer():
    data = {"name": clean("name", 80), "phone": clean("phone", 16), "address": clean("address", 200)}
    errors = []
    if len(data["name"]) < 2:
        errors.append("Nama minimal 2 karakter.")
    if not PHONE_RE.match(data["phone"]):
        errors.append("No. HP tidak valid (8-16 karakter: angka, +, -, spasi).")
    return data, errors


@app.route("/customers/new", methods=["GET", "POST"])
@admin_required
def customer_new():
    if request.method == "POST":
        data, errors = read_customer()
        if errors:
            return customer_form(data, errors), 422
        get_db().execute("INSERT INTO customers(name, phone, address, created_at) VALUES(?,?,?,?)",
                         (data["name"], data["phone"], data["address"], now()))
        audit("CUSTOMER_CREATE", data["name"])
        flash("Pelanggan ditambahkan.", "success")
        return redirect(url_for("customers"))
    return customer_form()


@app.route("/customers/<int:cid>/edit", methods=["GET", "POST"])
@admin_required
def customer_edit(cid):
    row = get_db().execute("SELECT * FROM customers WHERE id=?", (cid,)).fetchone() or abort(404)
    if request.method == "POST":
        data, errors = read_customer()
        if errors:
            return customer_form(data, errors), 422
        get_db().execute("UPDATE customers SET name=?, phone=?, address=? WHERE id=?",
                         (data["name"], data["phone"], data["address"], cid))
        audit("CUSTOMER_UPDATE", f"id={cid}")
        flash("Data pelanggan diperbarui.", "success")
        return redirect(url_for("customers"))
    return customer_form(dict(row))


@app.post("/customers/<int:cid>/delete")
@admin_required
def customer_delete(cid):
    try:
        get_db().execute("DELETE FROM customers WHERE id=?", (cid,))
        audit("CUSTOMER_DELETE", f"id={cid}")
        flash("Pelanggan dihapus.", "success")
    except sqlite3.IntegrityError:
        flash("Pelanggan tidak bisa dihapus karena masih punya transaksi.", "error")
    return redirect(url_for("customers"))


# --------------------------------------------------------------------------
# Layanan
# --------------------------------------------------------------------------
@app.get("/services")
@login_required
def services():
    rows = get_db().execute("SELECT * FROM services ORDER BY price").fetchall()
    return render_template("services.html", rows=rows)


def service_form(row=None, errors=None):
    v = row or {}
    return render_template("form.html", title="Edit Layanan" if row else "Tambah Layanan",
                           back=url_for("services"), errors=errors or [],
                           fields=[
                               {"name": "name", "label": "Nama layanan", "value": v.get("name", ""), "max": 60},
                               {"name": "price", "label": "Harga per pasang (Rp)", "type": "number", "value": v.get("price", ""), "min": 0, "max": 1000000},
                               {"name": "est_days", "label": "Estimasi pengerjaan (hari)", "type": "number", "value": v.get("est_days", 3), "min": 1, "max": 30},
                               {"name": "description", "label": "Deskripsi", "value": v.get("description", ""), "max": 200, "required": False},
                           ])


def read_service():
    data = {"name": clean("name", 60), "price": to_int("price", 0, 1_000_000),
            "est_days": to_int("est_days", 1, 30), "description": clean("description", 200)}
    errors = []
    if len(data["name"]) < 3:
        errors.append("Nama layanan minimal 3 karakter.")
    if data["price"] is None:
        errors.append("Harga harus angka 0 - 1.000.000.")
    if data["est_days"] is None:
        errors.append("Estimasi harus 1 - 30 hari.")
    return data, errors


@app.route("/services/new", methods=["GET", "POST"])
@admin_required
def service_new():
    if request.method == "POST":
        data, errors = read_service()
        if errors:
            return service_form(data, errors), 422
        try:
            get_db().execute("INSERT INTO services(name, price, est_days, description) VALUES(?,?,?,?)",
                             (data["name"], data["price"], data["est_days"], data["description"]))
        except sqlite3.IntegrityError:
            return service_form(data, ["Nama layanan sudah ada."]), 422
        audit("SERVICE_CREATE", data["name"])
        flash("Layanan ditambahkan.", "success")
        return redirect(url_for("services"))
    return service_form()


@app.route("/services/<int:sid>/edit", methods=["GET", "POST"])
@admin_required
def service_edit(sid):
    row = get_db().execute("SELECT * FROM services WHERE id=?", (sid,)).fetchone() or abort(404)
    if request.method == "POST":
        data, errors = read_service()
        if errors:
            return service_form(data, errors), 422
        try:
            get_db().execute("UPDATE services SET name=?, price=?, est_days=?, description=? WHERE id=?",
                             (data["name"], data["price"], data["est_days"], data["description"], sid))
        except sqlite3.IntegrityError:
            return service_form(data, ["Nama layanan sudah ada."]), 422
        audit("SERVICE_UPDATE", f"id={sid}")
        flash("Layanan diperbarui.", "success")
        return redirect(url_for("services"))
    return service_form(dict(row))


@app.post("/services/<int:sid>/delete")
@admin_required
def service_delete(sid):
    try:
        get_db().execute("DELETE FROM services WHERE id=?", (sid,))
        audit("SERVICE_DELETE", f"id={sid}")
        flash("Layanan dihapus.", "success")
    except sqlite3.IntegrityError:
        flash("Layanan tidak bisa dihapus karena dipakai di transaksi.", "error")
    return redirect(url_for("services"))


# --------------------------------------------------------------------------
# Transaksi / Order
# --------------------------------------------------------------------------
ORDER_SELECT = (
    "SELECT o.*, c.name AS customer, c.phone AS phone, s.name AS service FROM orders o "
    "JOIN customers c ON c.id=o.customer_id JOIN services s ON s.id=o.service_id ")


@app.get("/orders")
@login_required
def orders():
    status = request.args.get("status", "")
    if status in STATUSES:                                # whitelist, bukan input mentah
        rows = get_db().execute(ORDER_SELECT + "WHERE o.status=? ORDER BY o.id DESC", (status,)).fetchall()
    else:
        status = ""
        rows = get_db().execute(ORDER_SELECT + "ORDER BY o.id DESC").fetchall()
    return render_template("orders.html", rows=rows, status=status)


def order_form(values=None, errors=None, editing=None):
    db = get_db()
    return render_template("order_form.html", editing=editing, errors=errors or [], v=values or {},
                           customers=db.execute("SELECT id, name FROM customers ORDER BY name").fetchall(),
                           services=db.execute("SELECT id, name, price FROM services ORDER BY price").fetchall())


@app.route("/orders/new", methods=["GET", "POST"])
@admin_required
def order_new():
    if request.method == "POST":
        db = get_db()
        customer_name = clean("customer_name", 100)
        sid, qty = to_int("service_id", 1, 10**9), to_int("qty", 1, 50)
        note = clean("note", 200)
        svc = db.execute("SELECT * FROM services WHERE id=?", (sid,)).fetchone() if sid else None
        errors = []
        if not customer_name:
            errors.append("Nama pelanggan wajib diisi.")
        if not svc:
            errors.append("Pilih layanan yang valid.")
        if qty is None:
            errors.append("Jumlah pasang harus 1 - 50.")
        if errors:
            return order_form({"customer_name": customer_name, "service_id": sid, "qty": qty or 1, "note": note}, errors), 422
        cust = db.execute("SELECT id FROM customers WHERE LOWER(name) = LOWER(?)", (customer_name,)).fetchone()
        if cust:
            cid = cust["id"]
        else:
            cur = db.execute(
                "INSERT INTO customers(name, phone, address, created_at) VALUES(?,?,?,?)",
                (customer_name, "", "", now()),
            )
            cid = cur.lastrowid
        code = new_code()
        # Harga dihitung di server dari tabel layanan -> client tidak bisa memanipulasi harga
        db.execute(
            "INSERT INTO orders(code, customer_id, service_id, qty, unit_price, total, status, note,"
            " created_at, created_by) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (code, cid, sid, qty, svc["price"], svc["price"] * qty, "Diterima", note, now(), g.user["username"]))
        audit("ORDER_CREATE", code)
        flash(f"Transaksi {code} dibuat.", "success")
        return redirect(url_for("orders"))
    return order_form({"qty": 1})


@app.route("/orders/<int:oid>/edit", methods=["GET", "POST"])
@admin_required
def order_edit(oid):
    db = get_db()
    row = db.execute(ORDER_SELECT + "WHERE o.id=?", (oid,)).fetchone() or abort(404)
    if request.method == "POST":
        status, qty, note = clean("status", 20), to_int("qty", 1, 50), clean("note", 200)
        errors = []
        if status not in STATUSES:
            errors.append("Status tidak valid.")
        if qty is None:
            errors.append("Jumlah pasang harus 1 - 50.")
        if errors:
            return order_form({"status": status, "qty": qty or row["qty"], "note": note}, errors, row), 422
        db.execute("UPDATE orders SET status=?, qty=?, total=?, note=? WHERE id=?",
                   (status, qty, qty * row["unit_price"], note, oid))
        audit("ORDER_UPDATE", f"{row['code']} -> {status}")
        flash("Transaksi diperbarui.", "success")
        return redirect(url_for("orders"))
    return order_form(dict(row), editing=row)


@app.post("/orders/<int:oid>/delete")
@admin_required
def order_delete(oid):
    row = get_db().execute("SELECT code FROM orders WHERE id=?", (oid,)).fetchone() or abort(404)
    get_db().execute("DELETE FROM orders WHERE id=?", (oid,))
    audit("ORDER_DELETE", row["code"])
    flash("Transaksi dihapus.", "success")
    return redirect(url_for("orders"))


# --------------------------------------------------------------------------
# Panel Admin  (hanya admin) - manajemen user, audit log, status keamanan
# --------------------------------------------------------------------------
@app.get("/admin")
@admin_required
def admin():
    db = get_db()
    users = db.execute("SELECT id, username, role, created_at FROM users ORDER BY id").fetchall()
    logs = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 40").fetchall()
    uid = os.getuid() if hasattr(os, "getuid") else None
    posture = [
        ("Proses berjalan sebagai UID", str(uid) if uid is not None else "n/a", uid not in (None, 0)),
        ("Bukan root (least privilege)", "Ya" if uid not in (None, 0) else "TIDAK", uid not in (None, 0)),
        ("SECRET_KEY dari environment", "Ya (tidak di source code)", True),
        ("Password disimpan sebagai hash", "Ya (scrypt/pbkdf2)", True),
        ("Cookie HttpOnly + SameSite=Lax", "Aktif", True),
        ("Cookie Secure (HTTPS)", "Aktif" if app.config["SESSION_COOKIE_SECURE"] else "Nonaktif (mode lokal http)",
         app.config["SESSION_COOKIE_SECURE"]),
        ("CSRF token pada semua form POST", "Aktif", True),
        ("Batas login gagal", f"{MAX_FAILED_LOGINS}x / {LOCKOUT_MINUTES} menit", True),
    ]
    return render_template("admin.html", users=users, logs=logs, posture=posture)


@app.post("/admin/users")
@admin_required
def user_create():
    username, password, role = clean("username", 30), request.form.get("password", ""), clean("role", 10)
    errors = []
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username):
        errors.append("Username 3-30 karakter (huruf, angka, _ . -).")
    if len(password) < 8 or password.isdigit() or password.lower() == username.lower():
        errors.append("Password minimal 8 karakter, tidak boleh angka saja / sama dengan username.")
    if role not in ROLES:
        errors.append("Role tidak valid.")
    if not errors:
        try:
            get_db().execute("INSERT INTO users(username, password_hash, role, created_at) VALUES(?,?,?,?)",
                             (username, generate_password_hash(password), role, now()))
            audit("USER_CREATE", f"{username} ({role})")
            flash(f"Akun {username} dibuat.", "success")
            return redirect(url_for("admin"))
        except sqlite3.IntegrityError:
            errors.append("Username sudah dipakai.")
    for e in errors:
        flash(e, "error")
    return redirect(url_for("admin"))


@app.post("/admin/users/<int:uid>/delete")
@admin_required
def user_delete(uid):
    if uid == g.user["id"]:
        flash("Kamu tidak bisa menghapus akunmu sendiri.", "error")
        return redirect(url_for("admin"))
    row = get_db().execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone() or abort(404)
    get_db().execute("DELETE FROM users WHERE id=?", (uid,))
    audit("USER_DELETE", row["username"])
    flash(f"Akun {row['username']} dihapus.", "success")
    return redirect(url_for("admin"))


init_db()

if __name__ == "__main__":
    # Hanya untuk pengembangan lokal. Di Docker dipakai gunicorn (lihat Dockerfile).
    app.run(host="127.0.0.1", port=5000, debug=False)
