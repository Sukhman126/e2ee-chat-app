"""
shared/message_format.py

Defines the canonical JSON "envelope" that travels over the wire between
clients (relayed blindly by the server). The server only ever touches these
fields as opaque strings -- it never decodes ciphertext or key material.

Envelope shape (all binary fields are base64-encoded strings):
{
    "sender":          "<username>",
    "recipient":       "<username>",
    "ciphertext":      "<base64 AES-GCM ciphertext (includes appended tag)>",
    "nonce":           "<base64 12-byte GCM nonce>",
    "encrypted_key":   "<base64 RSA-OAEP encrypted AES-256 key>",
    "timestamp":       <float unix time>,
    "message_id":      "<uuid4>"
}
"""

import json
import time
import uuid
from dataclasses import dataclass, asdict
from typing import Optional

from shared.constants import (
    FIELD_SENDER,
    FIELD_RECIPIENT,
    FIELD_ENCRYPTED_MESSAGE,
    FIELD_NONCE,
    FIELD_ENCRYPTED_SESSION_KEY,
    FIELD_TIMESTAMP,
    FIELD_MESSAGE_ID,
)


@dataclass
class EncryptedEnvelope:
    """
    A single encrypted chat message ready for transport.

    This is intentionally a *dumb data container* -- it holds no crypto
    logic itself. All encryption/decryption happens in client/crypto/.
    """
    sender: str
    recipient: str
    ciphertext: str        # base64
    nonce: str              # base64
    encrypted_key: str      # base64 (RSA-OAEP wrapped AES key)
    timestamp: float
    message_id: str

    @staticmethod
    def new(sender: str, recipient: str, ciphertext_b64: str,
            nonce_b64: str, encrypted_key_b64: str) -> "EncryptedEnvelope":
        """Factory that auto-fills timestamp + a fresh random message id."""
        return EncryptedEnvelope(
            sender=sender,
            recipient=recipient,
            ciphertext=ciphertext_b64,
            nonce=nonce_b64,
            encrypted_key=encrypted_key_b64,
            timestamp=time.time(),
            message_id=str(uuid.uuid4()),
        )

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @staticmethod
    def from_dict(data: dict) -> "EncryptedEnvelope":
        return EncryptedEnvelope(
            sender=data[FIELD_SENDER],
            recipient=data[FIELD_RECIPIENT],
            ciphertext=data[FIELD_ENCRYPTED_MESSAGE],
            nonce=data[FIELD_NONCE],
            encrypted_key=data[FIELD_ENCRYPTED_SESSION_KEY],
            timestamp=float(data[FIELD_TIMESTAMP]),
            message_id=data[FIELD_MESSAGE_ID],
        )

    @staticmethod
    def from_json(raw: str) -> "EncryptedEnvelope":
        return EncryptedEnvelope.from_dict(json.loads(raw))


def is_envelope_fresh(envelope: EncryptedEnvelope, window_seconds: float) -> bool:
    """
    Replay-attack mitigation: reject any message whose timestamp is
    outside the allowed freshness window relative to "now".
    """
    now = time.time()
    return abs(now - envelope.timestamp) <= window_seconds


def validate_envelope_shape(data: dict) -> Optional[str]:
    """
    Cheap structural validation before attempting to parse an envelope.
    Returns an error string if invalid, or None if OK.
    """
    required = [
        FIELD_SENDER, FIELD_RECIPIENT, FIELD_ENCRYPTED_MESSAGE,
        FIELD_NONCE, FIELD_ENCRYPTED_SESSION_KEY, FIELD_TIMESTAMP,
        FIELD_MESSAGE_ID,
    ]
    for field in required:
        if field not in data:
            return f"Missing required field: {field}"
    return None
