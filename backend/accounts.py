"""
User accounts and log-in sessions.

Accounts are stored in Postgres when DATABASE_URL is set (for example a free
Neon database), so they survive restarts on Render. Without DATABASE_URL they
are stored in a local SQLite file, which is fine for running on your laptop.

Passwords are never stored. Only a salted PBKDF2-SHA256 hash is kept.
Session tokens are random; only their SHA-256 hash is stored.
"""

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
USE_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))

BASE_DIR = Path(__file__).resolve().parent
SQLITE_PATH = Path(
    os.getenv("SCAMSHIELD_ACCOUNTS_DB", str(BASE_DIR / "accounts.db"))
)

PBKDF2_ROUNDS = 240_000
SESSION_DAYS = 30
SESSION_SECONDS = SESSION_DAYS * 24 * 60 * 60

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MOBILE_PATTERN = re.compile(r"^\+?\d{10,13}$")

PROFILE_FIELDS = ("name", "age", "mobile", "gender", "address", "email")


class AccountError(Exception):
    """A problem the user can fix, with a message safe to show them."""


# ------------------------------------------------------------
# Database connection
# ------------------------------------------------------------

def _connect():
    if USE_POSTGRES:
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(DATABASE_URL, row_factory=dict_row)

    SQLITE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(SQLITE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def _sql(query):
    # SQLite uses ? placeholders, Postgres uses %s
    return query.replace("?", "%s") if USE_POSTGRES else query


def _run(query, params=(), fetch=None):
    connection = _connect()
    try:
        cursor = connection.cursor()
        cursor.execute(_sql(query), params)
        row = None
        if fetch == "one":
            row = cursor.fetchone()
            row = dict(row) if row else None
        connection.commit()
        return row
    finally:
        connection.close()


def init_accounts():
    id_column = (
        "SERIAL PRIMARY KEY" if USE_POSTGRES
        else "INTEGER PRIMARY KEY AUTOINCREMENT"
    )
    _run(f"""
        CREATE TABLE IF NOT EXISTS users (
            id {id_column},
            name TEXT NOT NULL,
            age TEXT,
            mobile TEXT NOT NULL UNIQUE,
            gender TEXT,
            address TEXT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at BIGINT NOT NULL
        )
    """)
    _run("""
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at BIGINT NOT NULL
        )
    """)


# ------------------------------------------------------------
# Passwords and tokens
# ------------------------------------------------------------

def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, PBKDF2_ROUNDS
    )
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    try:
        _, rounds, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(rounds)
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def _token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _public(user):
    return {field: user.get(field) or "" for field in PROFILE_FIELDS}


# ------------------------------------------------------------
# Accounts
# ------------------------------------------------------------

def create_user(data):
    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    mobile = re.sub(r"[\s-]", "", str(data.get("mobile", "")))
    password = str(data.get("password", ""))

    if not name:
        raise AccountError("Please enter your name.")
    if not EMAIL_PATTERN.match(email):
        raise AccountError("Please enter a valid email address.")
    if not MOBILE_PATTERN.match(mobile):
        raise AccountError("Please enter a valid mobile number.")
    if len(password) < 8:
        raise AccountError("Use a password of at least 8 characters.")

    existing = _run(
        "SELECT id FROM users WHERE email = ? OR mobile = ?",
        (email, mobile),
        fetch="one",
    )
    if existing:
        raise AccountError(
            "An account with this email or mobile number already exists. "
            "Please log in."
        )

    _run(
        """INSERT INTO users
           (name, age, mobile, gender, address, email, password_hash, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            name[:100],
            str(data.get("age", ""))[:3],
            mobile,
            str(data.get("gender", ""))[:40],
            str(data.get("address", "")).strip()[:300],
            email,
            hash_password(password),
            int(time.time()),
        ),
    )
    return _run("SELECT * FROM users WHERE email = ?", (email,), fetch="one")


def authenticate(identity, password):
    identity = str(identity).strip().lower()
    mobile = re.sub(r"[\s-]", "", identity)
    user = _run(
        "SELECT * FROM users WHERE email = ? OR mobile = ?",
        (identity, mobile),
        fetch="one",
    )
    if not user or not verify_password(password, user["password_hash"]):
        raise AccountError(
            "We could not match those details. "
            "Check your email/mobile number and password."
        )
    return user


# ------------------------------------------------------------
# Sessions
# ------------------------------------------------------------

def start_session(user_id):
    token = secrets.token_urlsafe(32)
    _run(
        "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        (_token_hash(token), user_id, int(time.time()) + SESSION_SECONDS),
    )
    return token


def user_for_session(token):
    if not token:
        return None
    row = _run(
        """SELECT users.* FROM sessions
           JOIN users ON users.id = sessions.user_id
           WHERE sessions.token_hash = ? AND sessions.expires_at > ?""",
        (_token_hash(token), int(time.time())),
        fetch="one",
    )
    return _public(row) if row else None


def end_session(token):
    if token:
        _run("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))


def public_profile(user):
    return _public(user)
