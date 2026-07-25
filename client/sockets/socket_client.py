"""
client/sockets/socket_client.py

Thin wrapper around python-socketio's Client that:
  - Connects to the relay server
  - Registers our PUBLIC key
  - Requests peers' public keys
  - Joins a private "room" with a chat peer
  - Sends/receives ENCRYPTED envelopes only

No plaintext or private key material ever crosses this boundary outward.
Incoming envelopes are handed off (still encrypted) to a callback that
the UI layer wires up to the hybrid_crypto.decrypt_message() function.
"""

import logging
import threading
from typing import Callable, Optional

import socketio

from client.crypto.rsa_keys import pem_to_public_key
from client.storage.key_store import cache_peer_public_key, get_cached_peer_public_key
from shared.constants import (
    EVENT_REGISTER_KEY, EVENT_REQUEST_KEY, EVENT_KEY_RESPONSE,
    EVENT_JOIN_ROOM, EVENT_SEND_MESSAGE, EVENT_RECEIVE_MESSAGE,
    EVENT_USER_LIST, EVENT_ERROR, EVENT_SYSTEM_NOTICE,
)
from shared.message_format import EncryptedEnvelope

logger = logging.getLogger(__name__)


class ChatSocketClient:
    def __init__(self, server_url: str, username: str):
        self.server_url = server_url
        self.username = username
        self.sio = socketio.Client(reconnection=True, logger=False, engineio_logger=False)

        # Callbacks the UI layer can set
        self.on_message_received: Optional[Callable[[EncryptedEnvelope], None]] = None
        self.on_system_notice: Optional[Callable[[str], None]] = None
        self.on_user_list: Optional[Callable[[list], None]] = None
        self.on_error: Optional[Callable[[str], None]] = None

        # Used to synchronously wait for a key-lookup response
        self._key_response_event = threading.Event()
        self._last_key_response: Optional[dict] = None

        self._register_handlers()

    # -- internal event wiring ------------------------------------------------

    def _register_handlers(self):
        @self.sio.event
        def connect():
            logger.info("Connected to server at %s", self.server_url)

        @self.sio.event
        def disconnect():
            logger.info("Disconnected from server")

        @self.sio.on(EVENT_KEY_RESPONSE)
        def _on_key_response(data):
            self._last_key_response = data
            self._key_response_event.set()

        @self.sio.on(EVENT_RECEIVE_MESSAGE)
        def _on_receive_message(data):
            try:
                envelope = EncryptedEnvelope.from_dict(data)
            except Exception as exc:
                logger.error("Received malformed envelope: %s", exc)
                return
            if self.on_message_received:
                self.on_message_received(envelope)

        @self.sio.on(EVENT_SYSTEM_NOTICE)
        def _on_system_notice(data):
            msg = (data or {}).get("message", "")
            logger.info("[server notice] %s", msg)
            if self.on_system_notice:
                self.on_system_notice(msg)

        @self.sio.on(EVENT_USER_LIST)
        def _on_user_list(data):
            users = (data or {}).get("online_users", [])
            if self.on_user_list:
                self.on_user_list(users)

        @self.sio.on(EVENT_ERROR)
        def _on_error(data):
            msg = (data or {}).get("error", "Unknown server error")
            logger.error("[server error] %s", msg)
            if self.on_error:
                self.on_error(msg)

    # -- public API -------------------------------------------------------------

    def connect(self):
        self.sio.connect(self.server_url)

    def disconnect(self):
        self.sio.disconnect()

    def register_public_key(self, public_key_pem: str):
        self.sio.emit(EVENT_REGISTER_KEY, {
            "username": self.username,
            "public_key": public_key_pem,
        })

    def fetch_peer_public_key(self, peer_username: str, timeout: float = 10.0):
        """
        Blocking request for a peer's public key. Returns an RSAPublicKey
        object, using a local cache to avoid repeat round-trips.
        """
        cached = get_cached_peer_public_key(peer_username)
        if cached:
            return cached

        self._key_response_event.clear()
        self._last_key_response = None
        self.sio.emit(EVENT_REQUEST_KEY, {"username": peer_username})

        if not self._key_response_event.wait(timeout=timeout):
            raise TimeoutError(f"Timed out waiting for {peer_username}'s public key")

        if not self._last_key_response:
            raise RuntimeError("No key response received")

        pem_str = self._last_key_response["public_key"]
        pub_key = pem_to_public_key(pem_str.encode("utf-8"))
        cache_peer_public_key(peer_username, pub_key)
        return pub_key

    def join_room_with(self, peer_username: str):
        self.sio.emit(EVENT_JOIN_ROOM, {"username": self.username, "peer": peer_username})

    def send_envelope(self, envelope: EncryptedEnvelope):
        """
        Send an already-encrypted envelope to the server for relay.
        The server (and any network attacker) will only ever see the
        JSON dict this produces -- ciphertext + nonce + wrapped key,
        never plaintext.
        """
        self.sio.emit(EVENT_SEND_MESSAGE, envelope.to_dict())
