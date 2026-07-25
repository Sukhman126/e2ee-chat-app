"""
server/app.py

Entrypoint for the E2EE chat relay server.

Run with:
    python server/app.py

The server:
  - Serves REST auth + key-lookup endpoints
  - Runs a SocketIO server for real-time relay of ENCRYPTED envelopes
  - Stores usernames + PUBLIC keys in a local SQLite DB
  - Never imports any decryption / private-key code (there isn't any here)

For the LAN demo, bind HOST=0.0.0.0 and have clients connect to your
machine's local IP (e.g. http://192.168.1.23:5000) so the attacker VM/
laptop on the same WiFi can sniff the traffic between them.
"""

import logging

from flask import Flask
from flask_socketio import SocketIO

from server.config import Config
from server.database.db import init_db
from server.routes.auth_routes import auth_bp
from server.routes.key_routes import key_bp
from server.sockets.chat_socket import register_chat_events
from shared.constants import LOG_FORMAT


def create_app() -> tuple[Flask, SocketIO]:
    logging.basicConfig(level=Config.LOG_LEVEL, format=LOG_FORMAT)
    logger = logging.getLogger(__name__)

    app = Flask(__name__)
    app.config["SECRET_KEY"] = Config.SECRET_KEY

    # Initialize DB (creates tables if missing)
    init_db()

    # REST blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(key_bp)

    @app.route("/health")
    def health():
        return {"status": "ok", "service": "e2ee-chat-server"}

    # SocketIO server
    socketio = SocketIO(
        app,
        cors_allowed_origins=Config.CORS_ALLOWED_ORIGINS,
        async_mode=Config.SOCKETIO_ASYNC_MODE,
    )
    register_chat_events(socketio)

    logger.info("E2EE chat server initialized. Google OAuth enabled=%s", Config.GOOGLE_OAUTH_ENABLED)
    return app, socketio


app, socketio = create_app()

if __name__ == "__main__":
    print(f"""
    ============================================================
     E2EE Chat Server (RELAY ONLY -- never sees plaintext)
     Listening on: {Config.HOST}:{Config.PORT}
     For LAN demo, share your machine's local IP with clients,
     e.g. http://<your-local-ip>:{Config.PORT}
    ============================================================
    """)
    socketio.run(app, host=Config.HOST, port=Config.PORT)
