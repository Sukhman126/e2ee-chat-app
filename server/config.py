"""
server/config.py

Central configuration for the Flask/SocketIO relay server.
No secrets/private keys ever live here -- the server never has access to
any client's private key, by design.
"""

import os
import secrets

from shared.constants import DEFAULT_SERVER_HOST, DEFAULT_SERVER_PORT


class Config:
    # Flask secret (session signing only -- NOT related to E2EE crypto)
    SECRET_KEY = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))

    HOST = os.environ.get("E2EE_SERVER_HOST", DEFAULT_SERVER_HOST)
    PORT = int(os.environ.get("E2EE_SERVER_PORT", DEFAULT_SERVER_PORT))

    # SQLite file for storing usernames + PUBLIC keys only.
    DATABASE_PATH = os.environ.get(
        "E2EE_DB_PATH",
        os.path.join(os.path.dirname(__file__), "database", "app.db"),
    )

    # SocketIO settings.
    # "threading" uses only the Python standard library -- no extra
    # dependency, and it works on every Python version (including newly
    # released ones where "eventlet" often lags behind and breaks).
    # If you want eventlet's higher concurrency for a large-scale
    # deployment, set E2EE_SOCKETIO_ASYNC_MODE=eventlet and make sure
    # `import eventlet; eventlet.monkey_patch()` runs first thing in
    # server/app.py, before any other imports.
    SOCKETIO_ASYNC_MODE = os.environ.get("E2EE_SOCKETIO_ASYNC_MODE", "threading")
    CORS_ALLOWED_ORIGINS = "*"   # demo only; restrict in real deployments

    # Google OAuth (optional). If not configured, server falls back to
    # simple username-based "login" (no password, demo purposes only).
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_OAUTH_ENABLED = bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)

    # Logging
    LOG_LEVEL = os.environ.get("E2EE_LOG_LEVEL", "INFO")
