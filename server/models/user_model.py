"""
server/models/user_model.py

Data-access layer for the `users` table. Encapsulates all SQL so the
routes/socket handlers stay clean. Only ever handles PUBLIC key material.
"""

from typing import Optional
from server.database.db import db_cursor


class UserModel:

    @staticmethod
    def upsert_user(username: str, public_key_pem: str, auth_method: str = "local") -> None:
        """Insert a new user or update their stored public key."""
        with db_cursor() as cur:
            cur.execute(
                """
                INSERT INTO users (username, public_key, auth_method)
                VALUES (?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    public_key = excluded.public_key,
                    auth_method = excluded.auth_method
                """,
                (username, public_key_pem, auth_method),
            )

    @staticmethod
    def set_sid(username: str, sid: Optional[str]) -> None:
        """Track which SocketIO session id a username is currently connected on."""
        with db_cursor() as cur:
            cur.execute("UPDATE users SET sid = ? WHERE username = ?", (sid, username))

    @staticmethod
    def get_public_key(username: str) -> Optional[str]:
        with db_cursor() as cur:
            cur.execute("SELECT public_key FROM users WHERE username = ?", (username,))
            row = cur.fetchone()
            return row["public_key"] if row else None

    @staticmethod
    def get_sid(username: str) -> Optional[str]:
        with db_cursor() as cur:
            cur.execute("SELECT sid FROM users WHERE username = ?", (username,))
            row = cur.fetchone()
            return row["sid"] if row else None

    @staticmethod
    def username_by_sid(sid: str) -> Optional[str]:
        with db_cursor() as cur:
            cur.execute("SELECT username FROM users WHERE sid = ?", (sid,))
            row = cur.fetchone()
            return row["username"] if row else None

    @staticmethod
    def list_online_users() -> list:
        with db_cursor() as cur:
            cur.execute("SELECT username FROM users WHERE sid IS NOT NULL")
            return [row["username"] for row in cur.fetchall()]

    @staticmethod
    def user_exists(username: str) -> bool:
        with db_cursor() as cur:
            cur.execute("SELECT 1 FROM users WHERE username = ?", (username,))
            return cur.fetchone() is not None
