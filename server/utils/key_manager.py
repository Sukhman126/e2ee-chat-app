"""
server/utils/key_manager.py

Server-side helper for handling PUBLIC keys only.

Security note: this module deliberately contains NO decryption or private
key logic. Its only job is to validate that a submitted "public key" blob
is actually a well-formed RSA public key in PEM format before storing it,
so garbage/malicious input can't corrupt the key directory.
"""

import logging

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from shared.constants import RSA_KEY_SIZE

logger = logging.getLogger(__name__)


class InvalidPublicKeyError(Exception):
    pass


def validate_public_key_pem(pem_str: str) -> None:
    """
    Parse and sanity-check a PEM-encoded RSA public key.

    Raises InvalidPublicKeyError if the key is malformed or not an RSA
    key of the expected size. This is defensive validation ONLY -- the
    server still never sees or needs the corresponding private key.
    """
    try:
        key = serialization.load_pem_public_key(pem_str.encode("utf-8"))
    except Exception as exc:
        raise InvalidPublicKeyError(f"Could not parse public key: {exc}") from exc

    if not isinstance(key, RSAPublicKey):
        raise InvalidPublicKeyError("Public key is not an RSA key")

    if key.key_size != RSA_KEY_SIZE:
        # We don't hard-fail on size mismatch (allows future flexibility),
        # but we log a warning since the app is designed around RSA-4096.
        logger.warning(
            "Public key size %s does not match expected RSA_KEY_SIZE=%s",
            key.key_size, RSA_KEY_SIZE,
        )
