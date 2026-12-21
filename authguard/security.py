"""The security building blocks, each from Python's standard library: scrypt password hashing, random tokens
stored only as hashes, password rules, and time-based one-time codes (TOTP, RFC 6238) for multi-factor sign-in."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse

SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 64}
# The most common passwords (a short sample of the public lists); anything here is refused outright.
COMMON = {"password", "password1", "password123", "123456", "12345678", "123456789", "1234567890", "qwerty", "qwerty123", "letmein", "welcome",
          "welcome1", "iloveyou", "admin", "admin123", "monkey", "dragon", "football", "baseball", "sunshine", "princess", "trustno1",
          "passw0rd", "p@ssw0rd", "abc123", "111111", "000000", "changeme", "secret", "superman", "batman", "starwars", "whatever",
          "passwordpassword", "correcthorsebatterystaple", "letmein123", "qwertyuiop", "1q2w3e4r", "zaq12wsx", "asdfghjkl"}
MIN_LENGTH = 12


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return f"scrypt${SCRYPT['n']}${SCRYPT['r']}${SCRYPT['p']}${base64.b64encode(salt).decode()}${base64.b64encode(key).decode()}"


def check_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, key = stored.split("$")
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=len(base64.b64decode(key)))
        return hmac.compare_digest(got, base64.b64decode(key))
    except (ValueError, TypeError):
        return False


DUMMY_HASH = hash_password(secrets.token_urlsafe(16))  # checked when there's no such user, so both answers take as long


def password_problem(password: str, username: str = "", email: str = "") -> str | None:
    """None if the password is acceptable; otherwise what's wrong, in plain words (NIST SP 800-63B style: length
    and a blocklist, no forced character classes)."""
    if len(password) < MIN_LENGTH:
        return f"Use at least {MIN_LENGTH} characters. A few unrelated words make a strong one."
    if len(password) > 256:
        return "That password is too long (256 characters at most)."
    low = password.lower()
    if low in COMMON or low.rstrip("0123456789!") in COMMON:
        return "That password is on the lists attackers try first. Choose another."
    for part in (username, email.split("@")[0] if email else ""):
        if part and len(part) >= 3 and part.lower() in low:
            return "Don't put your username or email in your password."
    if len(set(password)) <= 3:
        return "That password repeats too few characters."
    return None


def new_token(nbytes: int = 32) -> tuple[str, str]:
    """(the token to give out, the hash to keep). Only the hash is stored, so a copy of the database can't be used to sign in."""
    token = secrets.token_urlsafe(nbytes)
    return token, token_hash(token)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ---- TOTP (RFC 6238): the six-digit codes from an authenticator app ----
def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    counter = int((time.time() if at is None else at) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()  # SHA-1 is what RFC 6238 and every authenticator app use
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_ok(secret: str, code: str, at: float | None = None, window: int = 1) -> int | None:
    """The time step the code belongs to (one step either side, for clock drift), or None. The caller refuses a
    step it has already accepted, so a code can't be used twice."""
    code = "".join(ch for ch in str(code) if ch.isdigit())
    now = time.time() if at is None else at
    for drift in range(-window, window + 1):
        t = now + drift * 30
        if hmac.compare_digest(totp(secret, t), code):
            return int(t // 30)
    return None


def otpauth_uri(secret: str, account: str, issuer: str = "AuthGuard") -> str:
    label = urllib.parse.quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={urllib.parse.quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def recovery_codes(n: int = 10) -> list[str]:
    """One-time codes for when the phone is lost: xxxx-xxxx-xxxx, easy to read aloud and type."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return ["-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)) for _ in range(n)]
