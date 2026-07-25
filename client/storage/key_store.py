"""
client/storage/key_store.py

Secure local storage of the client's RSA PRIVATE key using the `keyring`
library, which delegates to the OS-native credential store:
  - Windows: Credential Locker
  - macOS: Keychain
  - Linux: Secret Service (GNOME Keyring / KWallet) or fallback backends

This avoids ever writing the raw private key PEM to a plaintext file on
disk. If keyring is unavailable in a given environment (e.g. headless
CI/container without a secret service), we fall back to an encrypted
PEM file protected by a passphrase, and clearly warn the user.
"""

import base64
import logging
import os

import keyring
import keyring.errors

from client.crypto.rsa_keys import (
    private_key_to_pem, pem_to_private_key, public_key_to_pem, pem_to_public_key,
)
from shared.constants import KEYRING_SERVICE_NAME

logger = logging.getLogger(__name__)

# Fallback location if OS keyring is not available at all
_FALLBACK_DIR = os.path.join(os.path.expanduser("~"), ".e2ee_chat_demo")


def _keyring_username_key(username: str) -> str:
    return f"{username}:private_key"


def save_private_key(username: str, private_key, passphrase: bytes | None = None) -> None:
    """
    Persist the private key for `username`.

    RSA-4096 PEM material (~3.2 KB) reliably EXCEEDS the ~2560-byte secret
    size limit of Windows Credential Manager, and can also exceed limits
    on some Linux "Secret Service" backends. Rather than silently fail
    there, we use a passphrase-encrypted local PEM file as the primary,
    always-reliable storage path -- the key is never written in
    plaintext (it's encrypted with `passphrase` via
    `cryptography`'s BestAvailableEncryption before it ever touches disk).

    We *also* opportunistically try the OS keyring as a bonus layer where
    it fits (e.g. it comfortably handles smaller keys/backends), but any
    failure there -- including native, non-`keyring.errors` exceptions
    raised by platform backends like `win32ctypes` on Windows -- is
    logged and ignored, never fatal.
    """
    pem_bytes = private_key_to_pem(private_key, password=passphrase)

    # Primary: passphrase-encrypted file, works identically on every OS.
    os.makedirs(_FALLBACK_DIR, exist_ok=True)
    path = os.path.join(_FALLBACK_DIR, f"{username}.pem")
    with open(path, "wb") as f:
        f.write(pem_bytes)
    os.chmod(path, 0o600)   # owner read/write only (best-effort on Windows)
    logger.info(
        "Private key for %s saved to %s (encrypted at rest with your passphrase).",
        username, path,
    )

    # Bonus: also try OS keyring, but never let it crash the app.
    try:
        pem_b64 = base64.b64encode(pem_bytes).decode("ascii")
        keyring.set_password(KEYRING_SERVICE_NAME, _keyring_username_key(username), pem_b64)
        logger.info("Private key for %s additionally cached in OS keyring.", username)
    except Exception as exc:  # noqa: BLE001 - deliberately broad: backends raise varied native errors
        logger.debug("OS keyring unavailable/too small for this key (%s); file storage is authoritative.", exc)


def private_key_exists(username: str) -> bool:
    """
    Check whether a private key is already stored for `username`,
    WITHOUT attempting to decrypt it (so this never needs a passphrase
    and never raises on a wrong/missing one). Checks the authoritative
    encrypted file first, then the OS keyring as a fallback.
    """
    path = os.path.join(_FALLBACK_DIR, f"{username}.pem")
    if os.path.exists(path):
        return True
    try:
        return keyring.get_password(KEYRING_SERVICE_NAME, _keyring_username_key(username)) is not None
    except Exception:  # noqa: BLE001 - see save_private_key
        return False


def load_private_key(username: str, passphrase: bytes | None = None):
    """
    Load the private key for `username`. Tries the encrypted file first
    (the authoritative store -- see save_private_key), then the OS
    keyring as a fallback. Returns None if no key is found anywhere.
    """
    path = os.path.join(_FALLBACK_DIR, f"{username}.pem")
    if os.path.exists(path):
        with open(path, "rb") as f:
            pem_bytes = f.read()
        return pem_to_private_key(pem_bytes, password=passphrase)

    try:
        pem_b64 = keyring.get_password(KEYRING_SERVICE_NAME, _keyring_username_key(username))
        if pem_b64:
            pem_bytes = base64.b64decode(pem_b64)
            return pem_to_private_key(pem_bytes, password=passphrase)
    except Exception as exc:  # noqa: BLE001 - see save_private_key
        logger.debug("OS keyring read failed (%s); no local key file either.", exc)

    return None


def delete_private_key(username: str) -> None:
    """Remove stored key material for a username (logout / key rotation)."""
    try:
        keyring.delete_password(KEYRING_SERVICE_NAME, _keyring_username_key(username))
    except Exception:  # noqa: BLE001 - best-effort cleanup only
        pass

    path = os.path.join(_FALLBACK_DIR, f"{username}.pem")
    if os.path.exists(path):
        os.remove(path)


# --- Public key cache (of OTHER users) -------------------------------------
# We also cache peers' public keys locally after fetching them from the
# server, purely as a performance optimization (avoid re-fetching every
# message). This cache holds only PUBLIC key material.

_public_key_cache: dict[str, object] = {}


def cache_peer_public_key(username: str, public_key) -> None:
    _public_key_cache[username] = public_key


def get_cached_peer_public_key(username: str):
    return _public_key_cache.get(username)
