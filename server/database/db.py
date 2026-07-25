"""
server/database/db.py

Extremely thin SQLite wrapper. The database stores ONLY:
  - usernames
  - RSA PUBLIC keys (PEM text)
  - last-seen socket session id (transient, for routing)

It never stores private keys, plaintext messages, or ciphertext at rest --
the server is a pure relay and does not persist chat history.
"""

import sqlite3
import threading
from contextlib import contextmanager

from server.config import Config

_local = threading.local()


def get_connection() -> sqlite3.Connection:
    """
    Return a thread-local SQLite connection. eventlet workers are
    cooperatively scheduled but we still keep one connection per
    greenlet/thread to avoid cross-thread sqlite3 issues.
    """
    if not hasattr(_local, "conn"):
        _local.conn = sqlite3.connect(Config.DATABASE_PATH, check_same_thread=False)
        _local.conn.row_factory = sqlite3.Row
    return _local.conn


@contextmanager
def db_cursor():
    conn = get_connection()
    cur = conn.cursor()
    try:
        yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()


def init_db() -> None:
    """Create tables if they do not already exist. Safe to call on every boot."""
    with db_cursor() as cur:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username    TEXT PRIMARY KEY,
                public_key  TEXT NOT NULL,      -- PEM-encoded RSA public key
                sid         TEXT,               -- current SocketIO session id (nullable)
                auth_method TEXT DEFAULT 'local',
                created_at  REAL DEFAULT (strftime('%s','now'))
            )
            """
        )
