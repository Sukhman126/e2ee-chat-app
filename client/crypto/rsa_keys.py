"""
client/crypto/rsa_keys.py

RSA-4096 key pair generation and PEM (de)serialization.

The RSA key pair is used ONLY for wrapping/unwrapping the ephemeral
AES-256 session key of each message (hybrid encryption) -- not for
encrypting message bodies directly, since RSA has strict size limits
and is much slower than AES for bulk data.

Private keys NEVER leave this client process. Only the public key is
ever sent to the server.
"""

import logging

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from shared.constants import RSA_KEY_SIZE, RSA_PUBLIC_EXPONENT

logger = logging.getLogger(__name__)


def generate_rsa_keypair() -> tuple[RSAPrivateKey, RSAPublicKey]:
    """
    Generate a fresh RSA-4096 key pair.

    RSA-4096 is chosen (vs. 2048) for a wide security margin appropriate
    for a long-lived identity key, at the cost of somewhat slower
    key-wrap operations -- acceptable since RSA here only ever encrypts
    a tiny 32-byte AES key, not full messages.
    """
    logger.info("Generating RSA-%d keypair (this may take a moment)...", RSA_KEY_SIZE)
    private_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )
    public_key = private_key.public_key()
    return private_key, public_key


def private_key_to_pem(private_key: RSAPrivateKey, password: bytes | None = None) -> bytes:
    """
    Serialize a private key to PEM. If `password` is provided, the PEM
    is encrypted with it (used before persisting to disk/keyring).
    """
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password else serialization.NoEncryption()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def pem_to_private_key(pem_bytes: bytes, password: bytes | None = None) -> RSAPrivateKey:
    return serialization.load_pem_private_key(pem_bytes, password=password)


def public_key_to_pem(public_key: RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def pem_to_public_key(pem_bytes: bytes) -> RSAPublicKey:
    return serialization.load_pem_public_key(pem_bytes)
