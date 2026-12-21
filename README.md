# 🔐 AuthGuard

Identity and access management: secure sign-in, roles enforced on the server, two-step sign-in with an authenticator app, and an audit trail of everything that happens to an account.

## What it does

- **Registration and sign-in** with passwords hashed by scrypt (a unique salt each), NIST-style password rules (12 characters or more, a blocklist of the most common passwords, not the username or email; no forced symbols), and the same answer and the same time whether or not an account exists.
- **Lockout and rate limits:** five wrong passwords lock the account for 15 minutes; sign-in, registration, password reset and code attempts are limited per address.
- **Sessions done carefully:** random tokens stored only as hashes, in an HttpOnly, SameSite=Strict cookie (Secure behind HTTPS), a 30-minute idle and 12-hour absolute expiry, a CSRF token required on every change, and a fresh session after each sign-in step. Members see where they're signed in and can sign out any device, or everywhere else.
- **Two-step sign-in (TOTP, RFC 6238)** with any authenticator app: set up with a key or an `otpauth://` link, confirmed with a code, a code can't be reused, and ten one-time **recovery codes** (stored hashed) for a lost phone. Administrators must have it on before the admin tools open, and can't turn it off.
- **Password reset** by an emailed link that works once, for 30 minutes, and signs the account out everywhere. Changing a password signs out every other session.
- **Role-based access control on the server:** user, auditor (reads accounts and the audit log) and admin (also changes them). Every admin route checks the permission itself; the pages only hide what someone can't do. There's always at least one administrator, a role change signs the person out so it takes effect at once, and a disabled account is signed out immediately.
- **An audit trail** of registrations, sign-ins, failures, lockouts, two-step changes, recovery codes used, resets, role changes, disabling and sign-outs, with who, which account, when and from where. The API can only add to it.
- **Security headers** on every response: a strict Content-Security-Policy, `X-Frame-Options: DENY`, `nosniff`, no referrer.
- **React pages** for signing in, the second step, registration, forgotten passwords, the account (two-step setup, recovery codes, password, sessions) and the admin view (accounts with role, status, two-step and sessions; unlock, disable, sign out; the audit log with a filter).

## Run it (Windows, macOS or Linux)

Python 3.10 or newer; nothing to install.

```
python -m authguard create-admin yourname you@example.org     # asks for the password
python -m authguard serve                                     # http://127.0.0.1:8000
```

Sign in, turn on two-step sign-in under My account, and the Admin tab opens. Emails (password resets) are printed in the server's window; a real deployment sends them with SMTP. Behind HTTPS, set `AUTHGUARD_SECURE_COOKIES=1` and `AUTHGUARD_SITE=https://your.site`.

Tests: `python -m unittest discover tests` (including RFC 6238's own test vectors). To rebuild the pages: `npm install` then `npm run build`.

## What's next

- WebAuthn passkeys
- SMTP sending and email verification at registration
- PostgreSQL for more than one server

## Built with

Python (standard library only: `hashlib.scrypt`, `hmac`, `secrets`, `sqlite3`, `wsgiref`), SQLite, React and esbuild. The plan's ASP.NET Core Identity, EF Core and PostgreSQL version is left for later; this one builds the same protections by hand, in the open, so each one can be read and tested.

## Responsible use

Built for learning and defense. Run it only on systems and accounts you own or are authorized to test.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
