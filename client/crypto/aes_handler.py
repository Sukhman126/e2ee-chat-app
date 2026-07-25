"""
client/crypto/aes_handler.py

AES-256-GCM symmetric encryption for message bodies.

AES-GCM is an AEAD (Authenticated Encryption with Associated Data) cipher:
it provides both CONFIDENTIALITY (encryption) and INTEGRITY/AUTHENTICITY
(a 128-bit auth tag) in a single primitive, so we don't need a separate
HMAC pass -- tampering with the ciphertext or nonce causes decryption to
raise an exception rather than silently returning corrupted plaintext.
"""

import logging

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from shared.constants import AES_KEY_SIZE_BYTES
from shared.crypto_utils import generate_nonce

logger = logging.getLogger(__name__)


class DecryptionError(Exception):
    """Raised when AES-GCM authentication fails (tampered/forged ciphertext,
    wrong key, or wrong nonce). Treat any occurrence as a potential attack."""
    pass


def generate_aes_key() -> bytes:
    """Generate a fresh random AES-256 key. A NEW key is generated for
    every single message (ephemeral session key) -- this limits the
    blast radius if any one key were ever somehow compromised, and
    avoids nonce-reuse concerns entirely since each key/nonce pair is
    used exactly once."""
    return AESGCM.generate_key(bit_length=AES_KEY_SIZE_BYTES * 8)


def aes_encrypt(plaintext: bytes, key: bytes, associated_data: bytes | None = None) -> tuple[bytes, bytes]:
    """
    Encrypt `plaintext` with AES-256-GCM under `key`.

    Returns (nonce, ciphertext_with_tag). The `cryptography` library's
    AESGCM.encrypt() appends the 16-byte auth tag to the ciphertext
    automatically, so ciphertext_with_tag = ciphertext || tag.

    `associated_data` (AAD) is optional extra data that is authenticated
    but NOT encrypted -- useful for binding metadata (like sender/recipient
    names) to the ciphertext so it can't be swapped without detection.
    """
    nonce = generate_nonce()
    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, associated_data)
    return nonce, ciphertext_with_tag


def aes_decrypt(nonce: bytes, ciphertext_with_tag: bytes, key: bytes,
                 associated_data: bytes | None = None) -> bytes:
    """
    Decrypt and verify AES-256-GCM ciphertext.

    Raises DecryptionError if authentication fails -- this is the
    critical check that stops a MITM attacker from tampering with
    messages in transit even though the server (and attacker) can see
    the encrypted bytes on the wire.
    """
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, associated_data)
        return plaintext
    except InvalidTag as exc:
        logger.error("AES-GCM authentication FAILED -- possible tampering or wrong key")
        raise DecryptionError("Message authentication failed (tampered or corrupted data)") from exc
