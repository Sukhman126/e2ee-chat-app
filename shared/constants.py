"""
shared/constants.py

Centralized constants used across server, client, and attacker modules.
Keeping these in one place avoids "magic string" drift between components
that must agree on wire-format field names and crypto parameters.
"""

# ----------------------------------------------------------------------------
# Network / Server
# ----------------------------------------------------------------------------
DEFAULT_SERVER_HOST = "0.0.0.0"      # server binds to all interfaces
DEFAULT_SERVER_PORT = 5000
DEFAULT_SERVER_URL = "http://127.0.0.1:5000"   # override with local IP for LAN demo

# ----------------------------------------------------------------------------
# SocketIO event names (must match exactly on server + client)
# ----------------------------------------------------------------------------
EVENT_CONNECT = "connect"
EVENT_DISCONNECT = "disconnect"
EVENT_REGISTER_KEY = "register_public_key"
EVENT_REQUEST_KEY = "request_public_key"
EVENT_KEY_RESPONSE = "public_key_response"
EVENT_JOIN_ROOM = "join_room"
EVENT_LEAVE_ROOM = "leave_room"
EVENT_SEND_MESSAGE = "send_encrypted_message"
EVENT_RECEIVE_MESSAGE = "receive_encrypted_message"
EVENT_USER_LIST = "user_list_update"
EVENT_ERROR = "server_error"
EVENT_SYSTEM_NOTICE = "system_notice"

# ----------------------------------------------------------------------------
# Cryptography parameters
# ----------------------------------------------------------------------------
RSA_KEY_SIZE = 4096                  # RSA-4096 for key exchange
RSA_PUBLIC_EXPONENT = 65537

AES_KEY_SIZE_BYTES = 32              # AES-256
AES_GCM_NONCE_SIZE_BYTES = 12        # 96-bit nonce, NIST-recommended for GCM
AES_GCM_TAG_SIZE_BYTES = 16          # 128-bit authentication tag

# RSA-OAEP padding uses SHA-256 for both the main hash and MGF1
RSA_OAEP_HASH = "SHA256"

# ----------------------------------------------------------------------------
# Replay-protection
# ----------------------------------------------------------------------------
MESSAGE_FRESHNESS_WINDOW_SECONDS = 60   # reject messages older/newer than this
NONCE_CACHE_MAX_SIZE = 10_000           # per-client seen-nonce cache size

# ----------------------------------------------------------------------------
# Wire-format field names (JSON payload keys)
# ----------------------------------------------------------------------------
FIELD_SENDER = "sender"
FIELD_RECIPIENT = "recipient"
FIELD_ENCRYPTED_MESSAGE = "ciphertext"        # AES-GCM ciphertext (base64)
FIELD_NONCE = "nonce"                         # AES-GCM nonce (base64)
FIELD_TAG = "tag"                             # AES-GCM auth tag (base64, if separate)
FIELD_ENCRYPTED_SESSION_KEY = "encrypted_key" # RSA-OAEP encrypted AES key (base64)
FIELD_TIMESTAMP = "timestamp"
FIELD_MESSAGE_ID = "message_id"               # random UUID, prevents replay
FIELD_SIGNATURE = "signature"                 # optional sender signature

# ----------------------------------------------------------------------------
# Misc
# ----------------------------------------------------------------------------
APP_NAME = "E2EE-Chat-Demo"
KEYRING_SERVICE_NAME = "e2ee_chat_app"        # namespace for OS keyring storage
LOG_FORMAT = "[%(asctime)s] %(levelname)s %(name)s: %(message)s"
