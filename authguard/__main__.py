"""python -m authguard serve [--port 8000] [--db authguard.db]      the API and the web pages, on this computer
python -m authguard create-admin USERNAME EMAIL [--db ...]        the first administrator (asks for the password)"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from wsgiref.simple_server import WSGIRequestHandler, make_server

from . import security as sec
from .app import AuthGuard, iso


class QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="authguard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--db", default="authguard.db")
    c = sub.add_parser("create-admin")
    c.add_argument("username")
    c.add_argument("email")
    c.add_argument("--db", default="authguard.db")
    a = ap.parse_args(argv)
    if a.cmd == "create-admin":
        app = AuthGuard(a.db)
        password = getpass.getpass("Password for the administrator: ")
        problem = sec.password_problem(password, a.username, a.email)
        if problem:
            print(problem)
            return 1
        app.run("INSERT INTO users (username, email, password, role, created) VALUES (?, ?, ?, 'admin', ?)", a.username.lower(), a.email.lower(), sec.hash_password(password), iso())
        app.run("INSERT INTO audit (at, event, actor, target, ip, detail) VALUES (?, 'admin_created', 'console', ?, '', 'from the command line')", iso(), a.username.lower())
        print(f"Created {a.username}. Sign in and turn on two-step sign-in; the admin tools open after that.")
        return 0
    # On http://127.0.0.1 the cookie can't be Secure; behind HTTPS set AUTHGUARD_SECURE_COOKIES=1 and AUTHGUARD_SITE.
    os.environ.setdefault("AUTHGUARD_PRINT_EMAIL", "1")
    app = AuthGuard(a.db, secure_cookies=os.environ.get("AUTHGUARD_SECURE_COOKIES") == "1", site=os.environ.get("AUTHGUARD_SITE", f"http://127.0.0.1:{a.port}"))
    print(f"AuthGuard: http://127.0.0.1:{a.port}  (Ctrl+C to stop). Emails are printed here.")
    make_server("127.0.0.1", a.port, app, handler_class=QuietHandler).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
