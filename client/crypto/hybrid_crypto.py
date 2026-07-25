"""
client/crypto/hybrid_crypto.py

Orchestrates the full hybrid-encryption flow described in the project spec:

  ENCRYPT (sender side):
    1. Generate a random AES-256 session key (fresh per message).
    2. Encrypt the message with AES-256-GCM using that key.
    3. Encrypt (wrap) the AES key with the RECIPIENT's RSA-4096 public
       key using OAEP padding.
    4. Package everything into an EncryptedEnvelope for transport.

  DECRYPT (recipient side):
    1. Unwrap the AES session key using the recipient's own RSA private key.
    2. Use the AES key to decrypt+verify the ciphertext with AES-GCM.

This is the standard "hybrid cryptosystem" pattern: asymmetric crypto
(RSA) solves key distribution, symmetric crypto (AES) does the actual
bulk/fast encryption. It also enforces freshness (anti-replay) and binds
sender/recipient identities as AES-GCM associated data (AAD) so an
attacker cannot re-route or relabel a captured envelope.
"""

import logging

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from client.crypto.aes_handler import generate_aes_key, aes_encrypt, aes_decrypt, DecryptionError
from shared.crypto_utils import b64encode, b64decode
from shared.message_format import EncryptedEnvelope, is_envelope_fresh
from shared.constants import MESSAGE_FRESHNESS_WINDOW_SECONDS

logger = logging.getLogger(__name__)


class HybridCryptoError(Exception):
    pass


def _rsa_oaep_padding() -> padding.OAEP:
    """
    Standard RSA-OAEP padding using SHA-256 for both the main hash and
    the MGF1 mask generation function. OAEP is required for RSA
    encryption in modern applications -- textbook/raw RSA is insecure.
    """
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _associated_data(sender: str, recipient: str) -> bytes:
    """
    Bind sender+recipient identity into the AES-GCM authentication tag
    as Associated Data (AAD). This means an attacker who intercepts an
    envelope cannot alter the `sender`/`recipient` fields and have it
    still decrypt successfully -- doing so would fail the GCM tag check.
    """
    return f"{sender}->{recipient}".encode("utf-8")


def encrypt_message(plaintext: str, sender: str, recipient: str,
                     recipient_public_key: RSAPublicKey) -> EncryptedEnvelope:
    """
    Full hybrid encryption of a chat message, ready to send to the server.
    """
    # 1. Fresh ephemeral AES-256 key for this message only
    aes_key = generate_aes_key()

    # 2. AES-256-GCM encrypt the plaintext, with sender/recipient as AAD
    aad = _associated_data(sender, recipient)
    nonce, ciphertext_with_tag = aes_encrypt(plaintext.encode("utf-8"), aes_key, associated_data=aad)

    # 3. Wrap the AES key with the recipient's RSA-4096 public key
    encrypted_aes_key = recipient_public_key.encrypt(aes_key, _rsa_oaep_padding())

    # 4. Package as a transport envelope (all binary fields base64-encoded)
    envelope = EncryptedEnvelope.new(
        sender=sender,
        recipient=recipient,
        ciphertext_b64=b64encode(ciphertext_with_tag),
        nonce_b64=b64encode(nonce),
        encrypted_key_b64=b64encode(encrypted_aes_key),
    )
    logger.debug("Encrypted message id=%s from=%s to=%s", envelope.message_id, sender, recipient)
    return envelope


def decrypt_message(envelope: EncryptedEnvelope, my_private_key: RSAPrivateKey,
                     enforce_freshness: bool = True) -> str:
    """
    Full hybrid decryption of a received envelope. Raises HybridCryptoError
    on any failure: expired/replayed message, tampered ciphertext, or
    wrong key -- all treated as security failures, not silently ignored.
    """
    if enforce_freshness and not is_envelope_fresh(envelope, MESSAGE_FRESHNESS_WINDOW_SECONDS):
        raise HybridCryptoError(
            f"Message {envelope.message_id} rejected: outside freshness window "
            f"(possible replay attack)"
        )

    try:
        aes_key = my_private_key.decrypt(b64decode(envelope.encrypted_key), _rsa_oaep_padding())
    except Exception as exc:
        raise HybridCryptoError(f"Failed to unwrap AES session key: {exc}") from exc

    aad = _associated_data(envelope.sender, envelope.recipient)
    try:
        plaintext_bytes = aes_decrypt(
            nonce=b64decode(envelope.nonce),
            ciphertext_with_tag=b64decode(envelope.ciphertext),
            key=aes_key,
            associated_data=aad,
        )
    except DecryptionError as exc:
        raise HybridCryptoError(str(exc)) from exc

    return plaintext_bytes.decode("utf-8")
