"""Pengujian keamanan otomatis ProprePas (Test 1-5 pada tugas + tambahan).

Jalankan dari folder proyek:   python -m unittest -v tests.test_security
Secret untuk pengujian dibuat ACAK di sini (tidak ada kredensial tetap di repo).
"""
import os
import re
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

ADMIN_PW = "A!" + secrets.token_urlsafe(12)
USER_PW = "U!" + secrets.token_urlsafe(12)
_tmp = tempfile.mkdtemp()
os.environ.update(SECRET_KEY=secrets.token_hex(32), ADMIN_USERNAME="admin", ADMIN_PASSWORD=ADMIN_PW,
                  USER_USERNAME="staf", USER_PASSWORD=USER_PW, DATABASE_PATH=os.path.join(_tmp, "t.db"))
import app as proprepas  # noqa: E402


def csrf_of(client, url="/login"):
    html = client.get(url).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, username, password):
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": csrf_of(client)})


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.c = proprepas.app.test_client()

    # ---- Test 1 ----
    def test1_login_berhasil(self):
        r = login(self.c, "admin", ADMIN_PW)
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/dashboard"))
        self.assertEqual(self.c.get("/dashboard").status_code, 200)

    # ---- Test 2 ----
    def test2_password_salah_ditolak(self):
        r = login(self.c, "admin", "password-salah")
        self.assertEqual(r.status_code, 401)
        self.assertIn("Username atau password salah", r.get_data(as_text=True))
        self.assertEqual(self.c.get("/dashboard").status_code, 302)   # tetap belum login

    def test2b_user_tak_dikenal_pesan_sama(self):
        r = login(self.c, "hantu", "apapun12345")
        self.assertEqual(r.status_code, 401)
        self.assertIn("Username atau password salah", r.get_data(as_text=True))

    # ---- Test 3 ----
    def test3_user_tidak_boleh_ke_admin(self):
        login(self.c, "staf", USER_PW)
        r = self.c.get("/admin")
        self.assertEqual(r.status_code, 403)
        self.assertIn("ACCESS DENIED", r.get_data(as_text=True))

    def test3b_user_tidak_boleh_create_update_delete(self):
        login(self.c, "staf", USER_PW)
        tok = csrf_of(self.c, "/dashboard")
        self.assertEqual(self.c.get("/customers/new").status_code, 403)
        for url in ("/customers/new", "/customers/1/edit", "/customers/1/delete",
                    "/services/new", "/services/1/delete", "/orders/new", "/orders/1/delete",
                    "/admin/users"):
            r = self.c.post(url, data={"csrf_token": tok, "name": "x"})
            self.assertEqual(r.status_code, 403, url)
        self.assertEqual(self.c.get("/customers").status_code, 200)      # tetap boleh READ

    def test3c_admin_boleh_crud(self):
        login(self.c, "admin", ADMIN_PW)
        tok = csrf_of(self.c, "/customers/new")
        r = self.c.post("/customers/new", data={"csrf_token": tok, "name": "Tes Admin",
                                                "phone": "081200000000", "address": "Jl. Tes"})
        self.assertEqual(r.status_code, 302)
        self.assertIn("Tes Admin", self.c.get("/customers").get_data(as_text=True))

    def test3d_belum_login_diarahkan_ke_login(self):
        for url in ("/dashboard", "/customers", "/orders", "/services", "/admin"):
            r = self.c.get(url)
            self.assertEqual(r.status_code, 302, url)
            self.assertTrue(r.headers["Location"].endswith("/login"), url)

    # ---- Test 4 ----
    def test4_tidak_ada_secret_di_source_code(self):
        bad = re.compile(r"""(password|secret|passwd)\w*\s*=\s*["'][^"']{4,}["']""", re.I)
        offenders = []
        for fn in ("app.py", "Dockerfile", "docker-compose.yml"):
            for n, line in enumerate(Path(ROOT, fn).read_text(encoding="utf-8").splitlines(), 1):
                if bad.search(line) and "os.environ" not in line:
                    offenders.append(f"{fn}:{n}: {line.strip()}")
        self.assertEqual(offenders, [], offenders)

    def test4b_password_di_database_berupa_hash(self):
        import sqlite3
        db = sqlite3.connect(os.environ["DATABASE_PATH"])
        hashes = [h for (h,) in db.execute("SELECT password_hash FROM users")]
        db.close()
        for h in hashes:
            self.assertRegex(h, r"^(scrypt|pbkdf2):")
            self.assertNotIn(ADMIN_PW, h)
            self.assertNotIn(USER_PW, h)

    # ---- Test 5 (bagian statis; bagian runtime: `docker exec proprepas id`) ----
    def test5_dockerfile_non_root_dan_minimal(self):
        text = Path(ROOT, "Dockerfile").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^USER\s+app\s*$")
        self.assertRegex(text, r"(?m)^FROM\s+python:[\w.]+-slim")
        self.assertNotRegex(text, r"(?m)^(ENV|ARG)\s+\w*(PASSWORD|SECRET)\w*=\S+")
        ign = Path(ROOT, ".dockerignore").read_text(encoding="utf-8")
        self.assertIn(".env", ign.splitlines())

    # ---- Tambahan ----
    def test6_csrf_wajib(self):
        login(self.c, "admin", ADMIN_PW)
        r = self.c.post("/customers/new", data={"name": "X", "phone": "081200000000"})
        self.assertEqual(r.status_code, 400)

    def test7_sql_injection_gagal(self):
        r = login(self.c, "admin' OR '1'='1' --", "x' OR '1'='1")
        self.assertEqual(r.status_code, 401)

    def test8_lockout_setelah_banyak_gagal(self):
        codes = [login(self.c, "korban", "salah-terus").status_code for _ in range(7)]
        self.assertEqual(codes[:5], [401] * 5)
        self.assertEqual(codes[5], 429)

    def test9_header_keamanan_dan_cookie(self):
        r = self.c.get("/login")
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
        cookie = " ".join(r.headers.getlist("Set-Cookie")).lower()
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=lax", cookie)

    def test10_harga_dihitung_server(self):
        login(self.c, "admin", ADMIN_PW)
        tok = csrf_of(self.c, "/orders/new")
        self.c.post("/orders/new", data={"csrf_token": tok, "customer_id": 1, "service_id": 1,
                                         "qty": 2, "total": 1, "unit_price": 1})
        import sqlite3
        db = sqlite3.connect(os.environ["DATABASE_PATH"])
        unit, total = db.execute("SELECT unit_price, total FROM orders ORDER BY id DESC LIMIT 1").fetchone()
        db.close()
        self.assertEqual(total, unit * 2)
        self.assertGreater(unit, 1)

    def test11_xss_di_escape(self):
        login(self.c, "admin", ADMIN_PW)
        tok = csrf_of(self.c, "/customers/new")
        self.c.post("/customers/new", data={"csrf_token": tok, "name": "<script>alert(1)</script>",
                                            "phone": "081200000000"})
        html = self.c.get("/customers").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
