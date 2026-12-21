"""The AuthGuard server: a small WSGI app (Python's standard library only) with a JSON API for the React pages.

Every permission is checked here, on the server; the pages only hide what someone can't do. Sessions are random
tokens in an HttpOnly, SameSite=Strict cookie, stored only as hashes, with an idle and an absolute expiry; every
change also needs the session's CSRF token in a header. Every sign-in, failure, lockout and change is written to
an audit log that the API can only add to.
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import security as sec

ROLES = ["user", "auditor", "admin"]
PERMISSIONS = {"user": set(), "auditor": {"users:read", "audit:read"}, "admin": {"users:read", "users:write", "audit:read"}}
IDLE_MINUTES, ABSOLUTE_HOURS = 30, 12
LOCK_AFTER, LOCK_MINUTES = 5, 15
RESET_MINUTES = 30
USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")
DIST = Path(__file__).resolve().parent.parent / "web" / "dist"

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user', disabled INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0, locked_until TEXT,
        totp_secret TEXT, totp_pending TEXT, totp_last_step INTEGER, created TEXT NOT NULL, last_login TEXT)""",
    """CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, csrf TEXT NOT NULL, created TEXT NOT NULL,
        last_seen TEXT NOT NULL, ip TEXT, agent TEXT, mfa_pending INTEGER NOT NULL DEFAULT 0)""",
    "CREATE TABLE IF NOT EXISTS recovery_codes (user_id INTEGER NOT NULL, code_hash TEXT NOT NULL, used TEXT)",
    "CREATE TABLE IF NOT EXISTS resets (token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, at TEXT NOT NULL, event TEXT NOT NULL, actor TEXT, target TEXT, ip TEXT, detail TEXT)""",
    "CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY, at TEXT NOT NULL, to_addr TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL)",
]


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(t: datetime | None = None) -> str:
    return (t or now()).isoformat(timespec="seconds")


class HTTPError(Exception):
    def __init__(self, status: int, message: str):
        self.status, self.message = status, message


def need(ok, status: int, message: str) -> None:
    if not ok:
        raise HTTPError(status, message)


class AuthGuard:
    def __init__(self, db_path: str = "authguard.db", secure_cookies: bool = True, site: str = "http://127.0.0.1:8000"):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.secure_cookies, self.site = secure_cookies, site.rstrip("/")
        self.hits: dict[str, list[float]] = {}
        with self.lock, self.db:
            for s in SCHEMA:
                self.db.execute(s)
        self.routes = [
            ("POST", "/api/register", self.register), ("POST", "/api/login", self.login), ("POST", "/api/login/mfa", self.login_mfa),
            ("POST", "/api/logout", self.logout), ("GET", "/api/me", self.me), ("POST", "/api/password", self.change_password),
            ("POST", "/api/password/forgot", self.forgot), ("POST", "/api/password/reset", self.reset),
            ("POST", "/api/mfa/start", self.mfa_start), ("POST", "/api/mfa/confirm", self.mfa_confirm), ("POST", "/api/mfa/off", self.mfa_off),
            ("POST", "/api/mfa/recovery", self.new_recovery), ("GET", "/api/sessions", self.my_sessions), ("POST", "/api/sessions/revoke", self.revoke_mine),
            ("GET", "/api/admin/users", self.admin_users), ("POST", "/api/admin/users/action", self.admin_action), ("GET", "/api/admin/audit", self.admin_audit),
        ]

    # ---- plumbing ----
    def q(self, sql: str, *args) -> list[sqlite3.Row]:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def one(self, sql: str, *args):
        rows = self.q(sql, *args)
        return rows[0] if rows else None

    def run(self, sql: str, *args) -> None:
        with self.lock, self.db:
            self.db.execute(sql, args)

    def audit(self, event: str, ctx: dict, target: str = "", detail: str = "", actor: str | None = None) -> None:
        who = actor if actor is not None else (ctx["user"]["username"] if ctx.get("user") else "")
        self.run("INSERT INTO audit (at, event, actor, target, ip, detail) VALUES (?, ?, ?, ?, ?, ?)", iso(), event, who, target, ctx["ip"], detail[:300])

    def limited(self, key: str, most: int, seconds: int) -> bool:
        t = time.monotonic()
        hits = [h for h in self.hits.get(key, []) if t - h < seconds]
        hits.append(t)
        self.hits[key] = hits
        return len(hits) > most

    def email(self, to: str, subject: str, body: str) -> None:
        """Queued in the outbox; a real deployment sends it with SMTP. In development it's printed to the console."""
        self.run("INSERT INTO outbox (at, to_addr, subject, body) VALUES (?, ?, ?, ?)", iso(), to, subject, body)
        if os.environ.get("AUTHGUARD_PRINT_EMAIL") == "1":
            print(f"\n--- email to {to}: {subject}\n{body}\n---", flush=True)

    def __call__(self, environ, start_response):
        method, path = environ["REQUEST_METHOD"], environ.get("PATH_INFO", "/")
        ctx = {"ip": environ.get("REMOTE_ADDR", ""), "agent": environ.get("HTTP_USER_AGENT", "")[:120], "cookies": self.cookies(environ),
               "csrf": environ.get("HTTP_X_CSRF_TOKEN", ""), "set_cookie": None, "user": None, "session": None}
        headers = [("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"),
                   ("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")]
        try:
            if not path.startswith("/api/"):
                return self.static(path, start_response, headers)
            if method != "GET":
                need(environ.get("CONTENT_TYPE", "").startswith("application/json"), 415, "Send JSON.")
                size = int(environ.get("CONTENT_LENGTH") or 0)
                need(size <= 20_000, 413, "That's too much.")
                ctx["body"] = json.loads(environ["wsgi.input"].read(size) or b"{}") if size else {}
                need(isinstance(ctx["body"], dict), 400, "Send a JSON object.")
            self.load_session(ctx)
            handler = next((h for m, p, h in self.routes if m == method and p == path), None)
            need(handler is not None, 404, "Not found.")
            if method != "GET" and handler not in (self.register, self.login, self.forgot, self.reset):
                need(ctx["session"] is not None and ctx["csrf"] == ctx["session"]["csrf"], 403, "Your session has expired. Please sign in again.")
            status, body = handler(ctx)
        except HTTPError as e:
            status, body = e.status, {"error": e.message}
        except (ValueError, KeyError) as e:
            status, body = 400, {"error": "That request wasn't understood."}
            print("[authguard]", repr(e), flush=True)
        if ctx["set_cookie"] is not None:
            headers.append(("Set-Cookie", ctx["set_cookie"]))
        data = json.dumps(body).encode()
        start_response(f"{status} {'OK' if status < 400 else 'Error'}", headers + [("Content-Type", "application/json"), ("Cache-Control", "no-store"), ("Content-Length", str(len(data)))])
        return [data]

    def static(self, path, start_response, headers):
        file = (DIST / (path.lstrip("/") or "index.html")).resolve()
        if not (DIST in file.parents and file.is_file()):
            file = DIST / "index.html"
        if not file.is_file():
            start_response("404 Not Found", headers + [("Content-Type", "text/plain")])
            return [b"Build the web pages first: npm run build"]
        data = file.read_bytes()
        start_response("200 OK", headers + [("Content-Type", mimetypes.guess_type(file.name)[0] or "application/octet-stream"), ("Content-Length", str(len(data)))])
        return [data]

    @staticmethod
    def cookies(environ) -> dict:
        out = {}
        for part in environ.get("HTTP_COOKIE", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k:
                out[k] = v
        return out

    def cookie(self, ctx, token: str | None) -> None:
        flags = "; HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if self.secure_cookies else "")
        ctx["set_cookie"] = f"ag_session={token}{flags}" if token else f"ag_session=; Max-Age=0{flags}"

    # ---- sessions ----
    def load_session(self, ctx) -> None:
        token = ctx["cookies"].get("ag_session")
        if not token:
            return
        s = self.one("SELECT * FROM sessions WHERE token = ?", sec.token_hash(token))
        if not s:
            return
        t = now()
        if t - datetime.fromisoformat(s["last_seen"]) > timedelta(minutes=IDLE_MINUTES) or t - datetime.fromisoformat(s["created"]) > timedelta(hours=ABSOLUTE_HOURS):
            self.run("DELETE FROM sessions WHERE token = ?", s["token"])
            self.cookie(ctx, None)
            return
        u = self.one("SELECT * FROM users WHERE id = ?", s["user_id"])
        if not u or u["disabled"]:
            self.run("DELETE FROM sessions WHERE token = ?", s["token"])
            return
        self.run("UPDATE sessions SET last_seen = ? WHERE token = ?", iso(t), s["token"])
        ctx["session"], ctx["user"] = s, u

    def start_session(self, ctx, user, mfa_pending: bool = False) -> str:
        token, hashed = sec.new_token()
        csrf = sec.new_token(16)[0]
        self.run("INSERT INTO sessions (token, user_id, csrf, created, last_seen, ip, agent, mfa_pending) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                 hashed, user["id"], csrf, iso(), iso(), ctx["ip"], ctx["agent"], 1 if mfa_pending else 0)
        self.cookie(ctx, token)
        ctx["session"] = self.one("SELECT * FROM sessions WHERE token = ?", hashed)
        return csrf

    def signed_in(self, ctx) -> sqlite3.Row:
        need(ctx["user"] is not None and not ctx["session"]["mfa_pending"], 401, "Please sign in.")
        return ctx["user"]

    def allowed(self, ctx, permission: str) -> sqlite3.Row:
        u = self.signed_in(ctx)
        need(permission in PERMISSIONS.get(u["role"], set()), 403, "You don't have permission for that.")
        need(u["role"] != "admin" or u["totp_secret"], 403, "Turn on two-step sign-in (My account) before using the admin tools.")
        return u

    def view(self, u, ctx=None) -> dict:
        return {"username": u["username"], "email": u["email"], "role": u["role"], "mfa": bool(u["totp_secret"]),
                "permissions": sorted(PERMISSIONS[u["role"]]), "csrf": ctx["session"]["csrf"] if ctx and ctx.get("session") else None,
                "recoveryLeft": self.one("SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used IS NULL", u["id"])["n"]}

    # ---- registration and sign-in ----
    def register(self, ctx):
        need(not self.limited(f"register|{ctx['ip']}", 5, 3600), 429, "Too many accounts from here. Try again later.")
        b = ctx["body"]
        username, email, password = str(b.get("username", "")).strip().lower(), str(b.get("email", "")).strip().lower(), str(b.get("password", ""))
        need(USERNAME.match(username) is not None, 400, "Usernames are 3 to 32 letters, numbers, dots, dashes or underscores.")
        need(EMAIL.match(email) is not None, 400, "Enter a valid email address.")
        problem = sec.password_problem(password, username, email)
        need(problem is None, 400, problem or "")
        need(not self.one("SELECT 1 FROM users WHERE username = ? OR email = ?", username, email), 409, "That username or email is already registered.")
        self.run("INSERT INTO users (username, email, password, created) VALUES (?, ?, ?, ?)", username, email, sec.hash_password(password), iso())
        self.audit("register", ctx, username, actor=username)
        return 201, {"ok": True}

    def login(self, ctx):
        b = ctx["body"]
        who = str(b.get("username", "")).strip().lower()
        need(not self.limited(f"login|{ctx['ip']}", 20, 600), 429, "Too many sign-in attempts from here. Wait ten minutes.")
        u = self.one("SELECT * FROM users WHERE username = ? OR email = ?", who, who)
        if u and u["locked_until"] and datetime.fromisoformat(u["locked_until"]) > now():
            sec.check_password(str(b.get("password", "")), sec.DUMMY_HASH)
            self.audit("login_blocked_locked", ctx, u["username"], actor="")
            raise HTTPError(423, f"This account is locked after too many failed attempts. Try again in {LOCK_MINUTES} minutes, or reset your password.")
        ok = sec.check_password(str(b.get("password", "")), u["password"] if u else sec.DUMMY_HASH)
        if not u or not ok or u["disabled"]:
            if u and not u["disabled"]:
                failed = u["failed"] + 1
                locked = iso(now() + timedelta(minutes=LOCK_MINUTES)) if failed >= LOCK_AFTER else None
                self.run("UPDATE users SET failed = ?, locked_until = ? WHERE id = ?", 0 if locked else failed, locked, u["id"])
                if locked:
                    self.audit("account_locked", ctx, u["username"], f"after {LOCK_AFTER} failed attempts", actor="")
            self.audit("login_failed", ctx, who[:40], "disabled" if u and u["disabled"] and ok else "", actor="")
            raise HTTPError(401, "That username and password don't match.")
        self.run("UPDATE users SET failed = 0, locked_until = NULL WHERE id = ?", u["id"])
        if u["totp_secret"]:
            self.start_session(ctx, u, mfa_pending=True)
            return 200, {"mfa": True, "csrf": ctx["session"]["csrf"]}
        self.start_session(ctx, u)
        self.run("UPDATE users SET last_login = ? WHERE id = ?", iso(), u["id"])
        self.audit("login", ctx, u["username"], actor=u["username"])
        return 200, {"me": self.view(u, ctx)}

    def login_mfa(self, ctx):
        """Step two: a code from the authenticator app, or a one-time recovery code."""
        need(ctx["session"] is not None and ctx["session"]["mfa_pending"], 401, "Please sign in first.")
        need(not self.limited(f"mfa|{ctx['session']['user_id']}", 5, 300), 429, "Too many codes tried. Sign in again in a few minutes.")
        u = ctx["user"]
        code = str(ctx["body"].get("code", "")).strip().lower()
        how = ""
        step = sec.totp_ok(u["totp_secret"], code) if code.replace(" ", "").isdigit() else None
        if step is not None and step != u["totp_last_step"]:
            self.run("UPDATE users SET totp_last_step = ? WHERE id = ?", step, u["id"])
            how = "authenticator"
        else:
            row = self.one("SELECT rowid AS rid FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used IS NULL", u["id"], sec.token_hash(code))
            if row:
                self.run("UPDATE recovery_codes SET used = ? WHERE rowid = ?", iso(), row["rid"])
                how = "recovery code"
        if not how:
            self.audit("mfa_failed", ctx, u["username"], actor="")
            raise HTTPError(401, "That code didn't work. Use the newest code from your app, or a recovery code.")
        self.run("DELETE FROM sessions WHERE token = ?", ctx["session"]["token"])  # a fresh session after the second step
        self.start_session(ctx, u)
        self.run("UPDATE users SET last_login = ? WHERE id = ?", iso(), u["id"])
        self.audit("login", ctx, u["username"], f"with {how}", actor=u["username"])
        return 200, {"me": self.view(u, ctx)}

    def logout(self, ctx):
        if ctx["session"]:
            self.run("DELETE FROM sessions WHERE token = ?", ctx["session"]["token"])
            self.audit("logout", ctx, ctx["user"]["username"])
        self.cookie(ctx, None)
        return 200, {"ok": True}

    def me(self, ctx):
        if not ctx["user"] or ctx["session"]["mfa_pending"]:
            return 200, {"me": None, "mfaPending": bool(ctx["session"] and ctx["session"]["mfa_pending"]), "csrf": ctx["session"]["csrf"] if ctx["session"] else None}
        return 200, {"me": self.view(ctx["user"], ctx)}

    # ---- passwords ----
    def change_password(self, ctx):
        u = self.signed_in(ctx)
        b = ctx["body"]
        need(sec.check_password(str(b.get("current", "")), u["password"]), 403, "Your current password isn't right.")
        problem = sec.password_problem(str(b.get("password", "")), u["username"], u["email"])
        need(problem is None, 400, problem or "")
        self.run("UPDATE users SET password = ? WHERE id = ?", sec.hash_password(b["password"]), u["id"])
        self.run("DELETE FROM sessions WHERE user_id = ? AND token != ?", u["id"], ctx["session"]["token"])
        self.audit("password_changed", ctx, u["username"], "other sessions signed out")
        return 200, {"ok": True}

    def forgot(self, ctx):
        need(not self.limited(f"forgot|{ctx['ip']}", 5, 3600), 429, "Too many requests. Try again later.")
        who = str(ctx["body"].get("who", "")).strip().lower()
        u = self.one("SELECT * FROM users WHERE (username = ? OR email = ?) AND disabled = 0", who, who)
        if u:
            token, hashed = sec.new_token()
            self.run("DELETE FROM resets WHERE user_id = ?", u["id"])
            self.run("INSERT INTO resets (token, user_id, expires) VALUES (?, ?, ?)", hashed, u["id"], iso(now() + timedelta(minutes=RESET_MINUTES)))
            self.email(u["email"], "Reset your AuthGuard password",
                       f"Someone asked to reset the password for {u['username']}. Open this link within {RESET_MINUTES} minutes:\n{self.site}/#reset={token}\n\nIf it wasn't you, ignore this email.")
            self.audit("password_reset_requested", ctx, u["username"], actor="")
        # The same answer either way, so this can't be used to find out who has an account.
        return 200, {"ok": True, "message": f"If that matches an account, a reset link is on its way. It works for {RESET_MINUTES} minutes."}

    def reset(self, ctx):
        need(not self.limited(f"reset|{ctx['ip']}", 10, 3600), 429, "Too many tries. Try again later.")
        b = ctx["body"]
        row = self.one("SELECT * FROM resets WHERE token = ?", sec.token_hash(str(b.get("token", ""))))
        need(row is not None and datetime.fromisoformat(row["expires"]) > now(), 400, "That link has expired or was already used. Ask for a new one.")
        u = self.one("SELECT * FROM users WHERE id = ?", row["user_id"])
        problem = sec.password_problem(str(b.get("password", "")), u["username"], u["email"])
        need(problem is None, 400, problem or "")
        self.run("UPDATE users SET password = ?, failed = 0, locked_until = NULL WHERE id = ?", sec.hash_password(b["password"]), u["id"])
        self.run("DELETE FROM resets WHERE user_id = ?", u["id"])
        self.run("DELETE FROM sessions WHERE user_id = ?", u["id"])
        self.audit("password_reset", ctx, u["username"], "all sessions signed out", actor="")
        return 200, {"ok": True}

    # ---- multi-factor ----
    def mfa_start(self, ctx):
        u = self.signed_in(ctx)
        need(not u["totp_secret"], 409, "Two-step sign-in is already on.")
        secret = sec.new_totp_secret()
        self.run("UPDATE users SET totp_pending = ? WHERE id = ?", secret, u["id"])
        return 200, {"secret": secret, "uri": sec.otpauth_uri(secret, u["username"])}

    def mfa_confirm(self, ctx):
        u = self.signed_in(ctx)
        need(u["totp_pending"], 400, "Start setting it up first.")
        step = sec.totp_ok(u["totp_pending"], str(ctx["body"].get("code", "")))
        need(step is not None, 400, "That code didn't match. Check the time on your phone, and use the newest code.")
        codes = sec.recovery_codes()
        self.run("UPDATE users SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = ? WHERE id = ?", step, u["id"])
        self.run("DELETE FROM recovery_codes WHERE user_id = ?", u["id"])
        for c in codes:
            self.run("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)", u["id"], sec.token_hash(c))
        self.audit("mfa_enabled", ctx, u["username"])
        return 200, {"recoveryCodes": codes}

    def new_recovery(self, ctx):
        u = self.signed_in(ctx)
        need(u["totp_secret"], 400, "Turn on two-step sign-in first.")
        need(sec.check_password(str(ctx["body"].get("password", "")), u["password"]), 403, "Your password isn't right.")
        codes = sec.recovery_codes()
        self.run("DELETE FROM recovery_codes WHERE user_id = ?", u["id"])
        for c in codes:
            self.run("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)", u["id"], sec.token_hash(c))
        self.audit("recovery_codes_replaced", ctx, u["username"])
        return 200, {"recoveryCodes": codes}

    def mfa_off(self, ctx):
        u = self.signed_in(ctx)
        need(sec.check_password(str(ctx["body"].get("password", "")), u["password"]), 403, "Your password isn't right.")
        need(u["role"] != "admin", 403, "Administrators must keep two-step sign-in on.")
        self.run("UPDATE users SET totp_secret = NULL, totp_pending = NULL WHERE id = ?", u["id"])
        self.run("DELETE FROM recovery_codes WHERE user_id = ?", u["id"])
        self.audit("mfa_disabled", ctx, u["username"])
        return 200, {"ok": True}

    # ---- my sessions ----
    def my_sessions(self, ctx):
        u = self.signed_in(ctx)
        rows = self.q("SELECT * FROM sessions WHERE user_id = ? AND mfa_pending = 0 ORDER BY last_seen DESC", u["id"])
        return 200, {"sessions": [{"id": r["token"][:12], "created": r["created"], "lastSeen": r["last_seen"], "ip": r["ip"], "agent": r["agent"],
                                   "current": r["token"] == ctx["session"]["token"]} for r in rows]}

    def revoke_mine(self, ctx):
        u = self.signed_in(ctx)
        sid = str(ctx["body"].get("id", ""))
        if sid == "others":
            self.run("DELETE FROM sessions WHERE user_id = ? AND token != ?", u["id"], ctx["session"]["token"])
        else:
            need(len(sid) == 12, 400, "Which session?")
            self.run("DELETE FROM sessions WHERE user_id = ? AND substr(token, 1, 12) = ?", u["id"], sid)
        self.audit("sessions_revoked", ctx, u["username"], sid)
        return 200, {"ok": True}

    # ---- administration ----
    def admin_users(self, ctx):
        self.allowed(ctx, "users:read")
        rows = self.q("SELECT * FROM users ORDER BY username")
        active = {r["user_id"]: r["n"] for r in self.q("SELECT user_id, COUNT(*) AS n FROM sessions WHERE mfa_pending = 0 GROUP BY user_id")}
        t = now()
        return 200, {"users": [{"username": r["username"], "email": r["email"], "role": r["role"], "disabled": bool(r["disabled"]), "mfa": bool(r["totp_secret"]),
                                "locked": bool(r["locked_until"] and datetime.fromisoformat(r["locked_until"]) > t), "created": r["created"],
                                "lastLogin": r["last_login"], "sessions": active.get(r["id"], 0)} for r in rows], "roles": ROLES}

    def admin_action(self, ctx):
        admin = self.allowed(ctx, "users:write")
        b = ctx["body"]
        target = self.one("SELECT * FROM users WHERE username = ?", str(b.get("username", "")))
        need(target is not None, 404, "No such user.")
        action = b.get("action")
        admins = self.one("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0")["n"]
        last_admin = target["role"] == "admin" and admins <= 1
        if action == "role":
            role = b.get("role")
            need(role in ROLES, 400, "Choose user, auditor or admin.")
            need(not (last_admin and role != "admin"), 409, "There must always be at least one administrator.")
            need(role != "admin" or target["totp_secret"], 409, "An administrator needs two-step sign-in on first.")
            self.run("UPDATE users SET role = ? WHERE id = ?", role, target["id"])
            self.run("DELETE FROM sessions WHERE user_id = ?", target["id"])  # new permissions start from a fresh sign-in
            self.audit("role_changed", ctx, target["username"], f"{target['role']} → {role}")
        elif action in ("disable", "enable"):
            need(not (action == "disable" and (last_admin or target["id"] == admin["id"])), 409, "You can't disable yourself or the last administrator.")
            self.run("UPDATE users SET disabled = ? WHERE id = ?", 1 if action == "disable" else 0, target["id"])
            if action == "disable":
                self.run("DELETE FROM sessions WHERE user_id = ?", target["id"])
            self.audit(f"account_{action}d", ctx, target["username"])
        elif action == "unlock":
            self.run("UPDATE users SET failed = 0, locked_until = NULL WHERE id = ?", target["id"])
            self.audit("account_unlocked", ctx, target["username"])
        elif action == "signout":
            self.run("DELETE FROM sessions WHERE user_id = ?", target["id"])
            self.audit("sessions_revoked", ctx, target["username"], "by an administrator")
        else:
            raise HTTPError(400, "Unknown action.")
        return 200, {"ok": True}

    def admin_audit(self, ctx):
        self.allowed(ctx, "audit:read")
        rows = self.q("SELECT * FROM audit ORDER BY id DESC LIMIT 500")
        return 200, {"events": [dict(r) for r in rows]}
