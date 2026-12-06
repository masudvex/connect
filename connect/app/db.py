"""SQLite access with parameterised queries only (no string-built SQL)."""
import sqlite3
from datetime import datetime, timezone

from .config import settings
from .security import new_share_token

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    token_version INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS profiles (
    user_id      INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    headline     TEXT NOT NULL DEFAULT '',
    bio          TEXT NOT NULL DEFAULT '',
    location     TEXT NOT NULL DEFAULT '',
    website      TEXT NOT NULL DEFAULT '',
    github       TEXT NOT NULL DEFAULT '',
    twitter      TEXT NOT NULL DEFAULT '',
    linkedin     TEXT NOT NULL DEFAULT '',
    avatar       TEXT,
    visibility   TEXT NOT NULL DEFAULT 'private'
                 CHECK (visibility IN ('private','link','public')),
    share_token  TEXT NOT NULL UNIQUE,
    updated_at   TEXT NOT NULL
);
"""

PROFILE_FIELDS = ("display_name", "headline", "bio", "location", "website", "github", "twitter", "linkedin")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(settings.db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db() -> None:
    conn = connect()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()


def get_db():
    """FastAPI dependency: one connection per request, committed on success."""
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ------------------------------------------------------------------- users
def create_user(conn, email: str, username: str, password_hash: str) -> int:
    """Create user and an empty private profile. Raises sqlite3.IntegrityError on duplicates."""
    cur = conn.execute(
        "INSERT INTO users (email, username, password_hash, created_at) VALUES (?,?,?,?)",
        (email, username, password_hash, _now()),
    )
    uid = cur.lastrowid
    conn.execute(
        "INSERT INTO profiles (user_id, display_name, share_token, updated_at) VALUES (?,?,?,?)",
        (uid, username, new_share_token(), _now()),
    )
    return uid


def get_user(conn, user_id: int):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_user_by_email(conn, email: str):
    return conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()


def bump_token_version(conn, user_id: int) -> None:
    """Invalidates every existing session token for this user."""
    conn.execute("UPDATE users SET token_version = token_version + 1 WHERE id = ?", (user_id,))


# ---------------------------------------------------------------- profiles
_PROFILE_SELECT = "SELECT p.*, u.username FROM profiles p JOIN users u ON u.id = p.user_id"


def get_profile(conn, user_id: int):
    return conn.execute(_PROFILE_SELECT + " WHERE p.user_id = ?", (user_id,)).fetchone()


def get_profile_by_username(conn, username: str):
    return conn.execute(_PROFILE_SELECT + " WHERE u.username = ?", (username,)).fetchone()


def get_profile_by_token(conn, token: str):
    return conn.execute(_PROFILE_SELECT + " WHERE p.share_token = ?", (token,)).fetchone()


def update_profile(conn, user_id: int, values: dict) -> None:
    cols = ", ".join(f"{f} = ?" for f in PROFILE_FIELDS)  # field names are a fixed whitelist
    conn.execute(
        f"UPDATE profiles SET {cols}, updated_at = ? WHERE user_id = ?",
        (*[values[f] for f in PROFILE_FIELDS], _now(), user_id),
    )


def set_avatar(conn, user_id: int, filename: str | None) -> None:
    conn.execute("UPDATE profiles SET avatar = ?, updated_at = ? WHERE user_id = ?", (filename, _now(), user_id))


def set_visibility(conn, user_id: int, visibility: str) -> None:
    conn.execute("UPDATE profiles SET visibility = ? WHERE user_id = ?", (visibility, user_id))


def rotate_share_token(conn, user_id: int) -> None:
    conn.execute("UPDATE profiles SET share_token = ? WHERE user_id = ?", (new_share_token(), user_id))
