"""
client/config.py

Client-side configuration. Nothing sensitive lives here -- private keys
are handled exclusively by client/storage/key_store.py via the OS keyring.
"""

import os

from shared.constants import DEFAULT_SERVER_URL


class ClientConfig:
    # Point this at the SERVER's local IP for the LAN/WiFi demo, e.g.
    # "http://192.168.1.23:5000". Defaults to localhost for single-machine
    # testing (two terminals on the same box).
    SERVER_URL = os.environ.get("E2EE_SERVER_URL", DEFAULT_SERVER_URL)

    # Passphrase used to encrypt the RSA private key at rest (keyring entry
    # or fallback PEM file). In the demo CLI the user is prompted for this
    # interactively; env var override is provided for scripted/testing use.
    KEY_PASSPHRASE = os.environ.get("E2EE_KEY_PASSPHRASE")

    # How long to wait for a peer's public key before giving up
    KEY_FETCH_TIMEOUT_SECONDS = float(os.environ.get("E2EE_KEY_FETCH_TIMEOUT", "10"))

    LOG_LEVEL = os.environ.get("E2EE_LOG_LEVEL", "WARNING")  # keep CLI clean by default
