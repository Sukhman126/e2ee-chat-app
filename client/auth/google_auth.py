"""
client/auth/google_auth.py

Client-side Google OAuth login (optional). Uses google-auth-oauthlib to
run an installed-app OAuth flow: opens a browser, user logs in to
Google, and we get back an ID token that the server verifies.

This module is completely independent from the E2EE message crypto --
it only establishes the chat *username* (the user's Google email). If
Google OAuth isn't configured (no client_secret.json), the CLI falls
back to simple local username entry (see client/ui/chat_cli.py).
"""

import logging
import os

import requests

logger = logging.getLogger(__name__)

SCOPES = ["openid", "https://www.googleapis.com/auth/userinfo.email"]
CLIENT_SECRET_FILE = os.environ.get("GOOGLE_CLIENT_SECRET_FILE", "client_secret.json")


class GoogleAuthUnavailable(Exception):
    pass


def google_login_flow(server_url: str) -> str:
    """
    Run the installed-app OAuth flow and verify the resulting ID token
    with the server. Returns the authenticated username (email).

    Requires a `client_secret.json` (downloaded from Google Cloud
    Console) to be present; if missing, raises GoogleAuthUnavailable so
    the caller can fall back to local-username auth.
    """
    if not os.path.exists(CLIENT_SECRET_FILE):
        raise GoogleAuthUnavailable(
            f"'{CLIENT_SECRET_FILE}' not found -- Google OAuth not configured on this client."
        )

    try:
        from google_auth_oauthlib.flow import InstalledAppFlow
    except ImportError as exc:
        raise GoogleAuthUnavailable(f"google-auth-oauthlib not installed: {exc}") from exc

    flow = InstalledAppFlow.from_client_secrets_file(CLIENT_SECRET_FILE, scopes=SCOPES)
    # Opens a local browser window for the user to authenticate.
    credentials = flow.run_local_server(port=0)

    id_token = credentials.id_token
    if not id_token:
        raise GoogleAuthUnavailable("Google did not return an ID token")

    resp = requests.post(f"{server_url}/auth/login/google/verify", json={"id_token": id_token}, timeout=10)
    resp.raise_for_status()
    data = resp.json()

    username = data.get("username")
    if not username:
        raise GoogleAuthUnavailable(f"Server rejected Google token: {data}")

    logger.info("Google OAuth login succeeded as %s", username)
    return username


def local_login_flow(server_url: str, desired_username: str) -> str:
    """Fallback: simple username registration with the server (no password)."""
    resp = requests.post(f"{server_url}/auth/login/local", json={"username": desired_username}, timeout=10)
    if resp.status_code != 200:
        raise RuntimeError(f"Login failed: {resp.json().get('error', resp.text)}")
    return resp.json()["username"]
