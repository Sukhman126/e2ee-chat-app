"""
server/routes/auth_routes.py

Authentication endpoints.

Two modes:
  1. Google OAuth (if GOOGLE_CLIENT_ID/SECRET are configured in env vars) --
     the client redirects to Google, and we verify the returned ID token.
  2. Local fallback -- a simple username registration with no password,
     intended for classroom / demo use only (clearly NOT production auth).

In both modes, authentication only establishes *identity* (a username).
It has nothing to do with the E2EE message encryption itself -- that is
fully independent and handled by RSA/AES keys generated on the client.
"""

import logging

from flask import Blueprint, request, jsonify

from server.config import Config
from server.models.user_model import UserModel

logger = logging.getLogger(__name__)

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


@auth_bp.route("/status", methods=["GET"])
def auth_status():
    """Tell clients whether Google OAuth is available or they should use
    the local-username fallback."""
    return jsonify({
        "google_oauth_enabled": Config.GOOGLE_OAUTH_ENABLED,
    })


@auth_bp.route("/login/local", methods=["POST"])
def login_local():
    """
    Fallback login: client just picks a username. No password.
    Rejects usernames already bound to an actively connected session
    to avoid identity collisions during the demo.
    """
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()

    if not username or len(username) > 64:
        return jsonify({"error": "Invalid username"}), 400

    if UserModel.user_exists(username) and UserModel.get_sid(username):
        return jsonify({"error": "Username already active. Choose another."}), 409

    logger.info("Local login for username=%s", username)
    return jsonify({"username": username, "auth_method": "local"}), 200


@auth_bp.route("/login/google/verify", methods=["POST"])
def login_google_verify():
    """
    Verify a Google ID token sent by the client (obtained via
    google-auth-oauthlib on the client side) and extract the user's
    email as their chat username.
    """
    if not Config.GOOGLE_OAUTH_ENABLED:
        return jsonify({"error": "Google OAuth not configured on server"}), 400

    data = request.get_json(silent=True) or {}
    id_token_str = data.get("id_token")
    if not id_token_str:
        return jsonify({"error": "Missing id_token"}), 400

    try:
        from google.oauth2 import id_token as google_id_token
        from google.auth.transport import requests as google_requests

        info = google_id_token.verify_oauth2_token(
            id_token_str, google_requests.Request(), Config.GOOGLE_CLIENT_ID
        )
        email = info.get("email")
        if not email:
            return jsonify({"error": "Token missing email claim"}), 400

        logger.info("Google login verified for %s", email)
        return jsonify({"username": email, "auth_method": "google"}), 200

    except Exception as exc:
        logger.warning("Google token verification failed: %s", exc)
        return jsonify({"error": "Invalid Google token"}), 401
