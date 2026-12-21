"""AuthGuard end to end through the WSGI app: registration, sign-in, lockout, sessions, MFA, recovery codes,
password reset, roles enforced on the server, CSRF, and the audit trail."""
import io
import json
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from authguard import security as sec  # noqa: E402
from authguard.app import AuthGuard, iso  # noqa: E402

PW = "violet-harbor-lantern-42"


class Client:
    def __init__(self, app, ip="10.0.0.1"):
        self.app, self.ip, self.cookie, self.csrf = app, ip, "", ""

    def call(self, method, path, body=None, csrf=True):
        data = json.dumps(body or {}).encode() if method != "GET" else b""
        env = {"REQUEST_METHOD": method, "PATH_INFO": path, "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(data)),
               "wsgi.input": io.BytesIO(data), "REMOTE_ADDR": self.ip, "HTTP_COOKIE": self.cookie, "HTTP_USER_AGENT": "test"}
        if csrf and self.csrf:
            env["HTTP_X_CSRF_TOKEN"] = self.csrf
        out = {}
        res = json.loads(b"".join(self.app(env, lambda s, h: out.update(status=s, headers=h))))
        for k, v in out["headers"]:
            if k == "Set-Cookie":
                self.cookie = v.split(";")[0] if "Max-Age=0" not in v else ""
        if isinstance(res, dict):
            self.csrf = (res.get("me") or {}).get("csrf") or res.get("csrf") or self.csrf
        return int(out["status"][:3]), res


class AuthGuardTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.app = AuthGuard(str(Path(self.dir.name) / "t.db"), secure_cookies=True, site="https://auth.example")
        self.c = Client(self.app)

    def tearDown(self):
        self.app.db.close()
        self.dir.cleanup()

    def register(self, name="maria", email=None, c=None):
        return (c or self.c).call("POST", "/api/register", {"username": name, "email": email or f"{name}@example.org", "password": PW})

    def login(self, name="maria", pw=PW, c=None):
        return (c or self.c).call("POST", "/api/login", {"username": name, "password": pw})

    def events(self):
        return [r["event"] for r in self.app.q("SELECT event FROM audit ORDER BY id")]

    def test_passwords_are_hashed_and_rules_are_plain(self):
        h = sec.hash_password(PW)
        self.assertTrue(h.startswith("scrypt$") and PW not in h)
        self.assertTrue(sec.check_password(PW, h) and not sec.check_password("nope", h))
        self.assertIn("at least 12", sec.password_problem("short"))
        self.assertIn("lists attackers try", sec.password_problem("passwordpassword"))
        self.assertIn("username", sec.password_problem("maria-is-great-2026", "maria"))
        self.assertIsNone(sec.password_problem(PW, "maria", "maria@example.org"))

    def test_register_sign_in_and_cookie(self):
        self.assertEqual(self.register()[0], 201)
        self.assertEqual(self.register()[0], 409)
        self.assertEqual(self.c.call("POST", "/api/register", {"username": "x", "email": "bad", "password": PW})[0], 400)
        code, res = self.login()
        self.assertEqual((code, res["me"]["role"]), (200, "user"))
        row = self.app.one("SELECT * FROM sessions")
        self.assertNotEqual(row["token"], self.c.cookie.split("=")[1], "only the hash is stored")
        self.assertEqual(self.c.call("GET", "/api/me")[1]["me"]["username"], "maria")
        self.assertEqual(self.c.call("POST", "/api/logout")[0], 200)
        self.assertIsNone(self.c.call("GET", "/api/me")[1]["me"])

    def test_wrong_password_and_lockout(self):
        self.register()
        for _ in range(4):
            self.assertEqual(self.login(pw="wrong-password-123")[0], 401)
        self.assertEqual(self.login(pw="wrong-password-123")[0], 401)
        self.assertEqual(self.login()[0], 423, "locked even with the right password")
        self.assertEqual(self.login("nobody")[1]["error"], "That username and password don't match.", "no hint whether the account exists")
        self.app.run("UPDATE users SET locked_until = ?", iso())
        self.assertEqual(self.login()[0], 200)
        self.assertIn("account_locked", self.events())

    def test_csrf_and_idle_expiry(self):
        self.register()
        self.login()
        self.assertEqual(self.c.call("POST", "/api/mfa/start", csrf=False)[0], 403)
        self.assertEqual(self.c.call("POST", "/api/mfa/start")[0], 200)
        self.app.run("UPDATE sessions SET last_seen = '2000-01-01T00:00:00+00:00'")
        self.assertIsNone(self.c.call("GET", "/api/me")[1]["me"])

    def test_mfa_with_codes_and_recovery(self):
        self.register()
        self.login()
        secret = self.c.call("POST", "/api/mfa/start")[1]["secret"]
        self.assertEqual(self.c.call("POST", "/api/mfa/confirm", {"code": "000000"})[0], 400)
        codes = self.c.call("POST", "/api/mfa/confirm", {"code": sec.totp(secret)})[1]["recoveryCodes"]
        self.assertEqual(len(codes), 10)
        self.c.call("POST", "/api/logout")
        code, res = self.login()
        self.assertTrue(res["mfa"])
        self.assertIsNone(self.c.call("GET", "/api/me")[1]["me"], "not signed in until the second step")
        self.assertEqual(self.c.call("POST", "/api/login/mfa", {"code": sec.totp(secret)})[0], 401, "the code used to confirm can't be reused")
        self.assertEqual(self.c.call("POST", "/api/login/mfa", {"code": sec.totp(secret, time.time() + 30)})[0], 200)
        self.c.call("POST", "/api/logout")
        self.login()
        self.assertEqual(self.c.call("POST", "/api/login/mfa", {"code": codes[0]})[0], 200)
        self.c.call("POST", "/api/logout")
        self.login()
        self.assertEqual(self.c.call("POST", "/api/login/mfa", {"code": codes[0]})[0], 401, "a recovery code works once")
        self.assertIn("mfa_enabled", self.events())

    def test_totp_matches_rfc_6238(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # the RFC's test key, "12345678901234567890"
        self.assertEqual(sec.totp(secret, 59, digits=8), "94287082")
        self.assertEqual(sec.totp(secret, 1111111109, digits=8), "07081804")

    def test_password_reset(self):
        self.register()
        other = Client(self.app, "10.0.0.2")
        self.login(c=other)
        a = self.c.call("POST", "/api/password/forgot", {"who": "nobody@example.org"})[1]
        b = self.c.call("POST", "/api/password/forgot", {"who": "maria@example.org"})[1]
        self.assertEqual(a, b, "same answer either way")
        token = re.search(r"#reset=([\w-]+)", self.app.one("SELECT body FROM outbox")["body"]).group(1)
        self.assertIn("https://auth.example/#reset=", self.app.one("SELECT body FROM outbox")["body"])
        self.assertEqual(self.c.call("POST", "/api/password/reset", {"token": token, "password": "short"})[0], 400)
        self.assertEqual(self.c.call("POST", "/api/password/reset", {"token": token, "password": "new-orchard-compass-77"})[0], 200)
        self.assertEqual(self.c.call("POST", "/api/password/reset", {"token": token, "password": "another-river-stone-55"})[0], 400, "once only")
        self.assertIsNone(other.call("GET", "/api/me")[1]["me"], "signed out everywhere")
        self.assertEqual(self.login(pw="new-orchard-compass-77")[0], 200)

    def test_roles_are_enforced_on_the_server(self):
        self.register()
        self.register("admin1")
        self.register("aud")
        self.app.run("UPDATE users SET role = 'admin' WHERE username = 'admin1'")
        self.app.run("UPDATE users SET role = 'auditor' WHERE username = 'aud'")
        self.login()
        self.assertEqual(self.c.call("GET", "/api/admin/users")[0], 403)
        aud = Client(self.app, "10.0.0.3")
        self.login("aud", c=aud)
        self.assertEqual(aud.call("GET", "/api/admin/users")[0], 200)
        self.assertEqual(aud.call("POST", "/api/admin/users/action", {"username": "maria", "action": "disable"})[0], 403, "auditors only read")
        adm = Client(self.app, "10.0.0.4")
        self.login("admin1", c=adm)
        self.assertEqual(adm.call("GET", "/api/admin/users")[0], 403, "an admin needs MFA first")
        secret = adm.call("POST", "/api/mfa/start")[1]["secret"]
        adm.call("POST", "/api/mfa/confirm", {"code": sec.totp(secret)})
        self.assertEqual(adm.call("GET", "/api/admin/users")[0], 200)
        self.assertEqual(adm.call("POST", "/api/admin/users/action", {"username": "admin1", "action": "role", "role": "user"})[0], 409, "the last admin stays")
        self.assertEqual(adm.call("POST", "/api/admin/users/action", {"username": "maria", "action": "role", "role": "admin"})[0], 409, "admins need MFA")
        self.assertEqual(adm.call("POST", "/api/admin/users/action", {"username": "maria", "action": "disable"})[0], 200)
        self.assertIsNone(self.c.call("GET", "/api/me")[1]["me"], "a disabled account is signed out")
        self.assertEqual(self.login()[0], 401)
        self.assertEqual(adm.call("POST", "/api/admin/users/action", {"username": "aud", "action": "role", "role": "user"})[0], 200)
        self.assertEqual(aud.call("GET", "/api/admin/users")[0], 401, "a role change signs them out")
        log = adm.call("GET", "/api/admin/audit")[1]["events"]
        self.assertTrue(any(e["event"] == "role_changed" and e["detail"] == "auditor → user" for e in log))
        self.assertFalse(any(r[0] == "DELETE" and "audit" in r[1] for r in self.app.routes), "there's no way to delete the audit log")

    def test_headers_and_bad_requests(self):
        out = {}
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/api/login", "CONTENT_TYPE": "text/plain", "CONTENT_LENGTH": "0", "wsgi.input": io.BytesIO(b""), "REMOTE_ADDR": "1.1.1.1"}
        self.app(env, lambda s, h: out.update(status=s, headers=dict(h)))
        self.assertTrue(out["status"].startswith("415"))
        self.assertEqual(out["headers"]["X-Frame-Options"], "DENY")
        self.register()
        self.login()
        self.assertIn("HttpOnly; SameSite=Strict", [v for k, v in self._headers_of_login() if k == "Set-Cookie"][0])

    def _headers_of_login(self):
        data = json.dumps({"username": "maria", "password": PW}).encode()
        out = {}
        self.app({"REQUEST_METHOD": "POST", "PATH_INFO": "/api/login", "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(data)),
                  "wsgi.input": io.BytesIO(data), "REMOTE_ADDR": "9.9.9.9"}, lambda s, h: out.update(h=h))
        return out["h"]


if __name__ == "__main__":
    unittest.main()
