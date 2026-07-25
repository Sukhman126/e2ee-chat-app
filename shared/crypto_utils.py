"""
shared/crypto_utils.py

Small, dependency-light helper functions shared by client crypto modules
and (in read-only/inspection form) by the attacker's analysis tools.

IMPORTANT: This module does NOT hold any private keys or perform actual
encryption/decryption -- that logic lives in client/crypto/. It only
provides encoding/formatting helpers so both sides agree on wire format.
"""

import base64
import os
import time

from shared.constants import AES_GCM_NONCE_SIZE_BYTES


def b64encode(data: bytes) -> str:
    """Encode raw bytes as a base64 ASCII string for JSON transport."""
    return base64.b64encode(data).decode("ascii")


def b64decode(data: str) -> bytes:
    """Decode a base64 ASCII string back into raw bytes."""
    return base64.b64decode(data.encode("ascii"))


def generate_nonce(size: int = AES_GCM_NONCE_SIZE_BYTES) -> bytes:
    """
    Generate a cryptographically secure random nonce for AES-GCM.

    A fresh, unpredictable nonce MUST be used for every encryption
    operation with the same key. Since we also generate a fresh AES key
    per message (hybrid encryption), nonce reuse risk is minimal, but we
    still use os.urandom for correctness and defense-in-depth.
    """
    return os.urandom(size)


def current_timestamp() -> float:
    """Wall-clock unix timestamp, used for replay-protection windows."""
    return time.time()


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """
    Constant-time byte comparison to avoid timing side-channels when
    comparing MACs/tags/tokens manually (GCM tag check itself is already
    handled internally by the `cryptography` library, but this helper is
    provided for any other manual comparisons, e.g. verifying signatures).
    """
    import hmac
    return hmac.compare_digest(a, b)
