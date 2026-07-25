"""
server/sockets/chat_socket.py

This module is the heart of the "server is a blind relay" guarantee.

The server:
  - Accepts a client's PUBLIC key and stores it (register_public_key)
  - Answers "what is X's public key?" lookups (request_public_key)
  - Puts two users in a private SocketIO "room" together (join_room)
  - Forwards encrypted envelopes verbatim from sender to recipient
    (send_encrypted_message -> receive_encrypted_message)

At no point does it decrypt, inspect, log the plaintext of, or attempt
to make sense of the `ciphertext` / `encrypted_key` fields. It only reads
the *routing* fields (sender, recipient) to know where to forward the
opaque blob. This is enforced by design: this file simply never imports
any private-key or AES/RSA decryption code -- that code does not exist
anywhere on the server.
"""

import logging

from flask_socketio import join_room as sio_join_room, leave_room as sio_leave_room, emit

from server.models.user_model import UserModel
from server.utils.key_manager import validate_public_key_pem, InvalidPublicKeyError
from shared.constants import (
    EVENT_REGISTER_KEY, EVENT_REQUEST_KEY, EVENT_KEY_RESPONSE,
    EVENT_JOIN_ROOM, EVENT_LEAVE_ROOM, EVENT_SEND_MESSAGE,
    EVENT_RECEIVE_MESSAGE, EVENT_USER_LIST, EVENT_ERROR, EVENT_SYSTEM_NOTICE,
    FIELD_SENDER, FIELD_RECIPIENT,
)
from shared.message_format import validate_envelope_shape

logger = logging.getLogger(__name__)


def _room_name(user_a: str, user_b: str) -> str:
    """Deterministic room name for a 2-party chat, independent of who joins first."""
    return "dm::" + "::".join(sorted([user_a, user_b]))


def register_chat_events(socketio):
    """
    Attach all SocketIO event handlers to the given Flask-SocketIO
    instance. Called once from server/app.py at startup.
    """

    @socketio.on(EVENT_REGISTER_KEY)
    def handle_register_key(data):
        """
        Client sends: { "username": "...", "public_key": "<PEM>" }
        Server validates it PARSES as an RSA public key, then stores it.
        The server never generates, sees, or needs the private key.
        """
        from flask import request as flask_request  # local import: sid access
        username = (data or {}).get("username", "").strip()
        public_key_pem = (data or {}).get("public_key", "")

        if not username or not public_key_pem:
            emit(EVENT_ERROR, {"error": "username and public_key are required"})
            return

        try:
            validate_public_key_pem(public_key_pem)
        except InvalidPublicKeyError as exc:
            logger.warning("Rejected invalid public key from %s: %s", username, exc)
            emit(EVENT_ERROR, {"error": f"Invalid public key: {exc}"})
            return

        UserModel.upsert_user(username, public_key_pem)
        UserModel.set_sid(username, flask_request.sid)

        logger.info("Registered public key for user=%s sid=%s", username, flask_request.sid)
        emit(EVENT_SYSTEM_NOTICE, {"message": f"Public key registered for {username}"})

        # Broadcast updated presence list to everyone
        emit(EVENT_USER_LIST, {"online_users": UserModel.list_online_users()}, broadcast=True)

    @socketio.on(EVENT_REQUEST_KEY)
    def handle_request_key(data):
        """Client asks: 'what is <username>'s public key?' """
        target_username = (data or {}).get("username", "").strip()
        pub_key = UserModel.get_public_key(target_username)

        if not pub_key:
            emit(EVENT_ERROR, {"error": f"No public key found for {target_username}"})
            return

        emit(EVENT_KEY_RESPONSE, {"username": target_username, "public_key": pub_key})

    @socketio.on(EVENT_JOIN_ROOM)
    def handle_join_room(data):
        """
        Client wants to start a DM session with another user.
        Both clients must call this (with each other as target) to end
        up in the same deterministic room.
        """
        from flask import request as flask_request
        my_username = (data or {}).get("username", "").strip()
        peer_username = (data or {}).get("peer", "").strip()

        if not my_username or not peer_username:
            emit(EVENT_ERROR, {"error": "username and peer are required to join a room"})
            return

        room = _room_name(my_username, peer_username)
        sio_join_room(room)
        logger.info("sid=%s (%s) joined room=%s", flask_request.sid, my_username, room)
        emit(EVENT_SYSTEM_NOTICE, {"message": f"Joined secure room with {peer_username}", "room": room})

    @socketio.on(EVENT_LEAVE_ROOM)
    def handle_leave_room(data):
        my_username = (data or {}).get("username", "").strip()
        peer_username = (data or {}).get("peer", "").strip()
        room = _room_name(my_username, peer_username)
        sio_leave_room(room)
        emit(EVENT_SYSTEM_NOTICE, {"message": f"Left room with {peer_username}"})

    @socketio.on(EVENT_SEND_MESSAGE)
    def handle_send_message(envelope: dict):
        """
        THE CRITICAL RELAY PATH.

        `envelope` is a JSON dict matching shared.message_format.EncryptedEnvelope:
            sender, recipient, ciphertext, nonce, encrypted_key,
            timestamp, message_id

        The server:
          1. Validates the envelope has the right SHAPE (fields present).
          2. Does NOT validate or touch the cryptographic contents.
          3. Forwards the envelope, byte-for-byte, into the shared room.

        This is the code that proves the server is a blind relay: notice
        there is no `cryptography` import anywhere in this function, and
        no private key exists anywhere on the server process.
        """
        error = validate_envelope_shape(envelope or {})
        if error:
            emit(EVENT_ERROR, {"error": error})
            return

        sender = envelope[FIELD_SENDER]
        recipient = envelope[FIELD_RECIPIENT]
        room = _room_name(sender, recipient)

        logger.info(
            "Relaying opaque envelope id=%s from=%s to=%s (%d bytes ciphertext, server cannot read it)",
            envelope.get("message_id"), sender, recipient, len(envelope.get("ciphertext", "")),
        )

        # Forward verbatim to the room, excluding the sender's own socket
        # (skip_sid could be used, but for a 2-party demo room broadcast
        # is fine -- the recipient's client filters/handles it).
        emit(EVENT_RECEIVE_MESSAGE, envelope, room=room, include_self=False)

    @socketio.on("disconnect")
    def handle_disconnect():
        from flask import request as flask_request
        username = UserModel.username_by_sid(flask_request.sid)
        if username:
            UserModel.set_sid(username, None)
            logger.info("User %s disconnected (sid=%s)", username, flask_request.sid)
            emit(EVENT_USER_LIST, {"online_users": UserModel.list_online_users()}, broadcast=True)
