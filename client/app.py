"""
client/app.py

Entrypoint for a chat CLIENT.

Run with:
    python client/app.py

Flow:
  1. Auth: try Google OAuth, fall back to local username.
  2. Keys: load existing RSA-4096 keypair from secure storage (OS keyring),
     or generate a new one on first run and persist it.
  3. Register our PUBLIC key with the server.
  4. Fetch the peer's PUBLIC key.
  5. Join a private room with the peer.
  6. Loop: read plaintext from stdin -> hybrid-encrypt -> send envelope.
           On receipt of an envelope -> hybrid-decrypt -> display plaintext.

At no point does this process send the RSA private key, the AES session
key, or any plaintext to the server -- only PEM public keys and encrypted
envelopes cross the network boundary.
"""

import logging
import sys
import threading
import time

from client.config import ClientConfig
from client.utils.helpers import setup_logging, prompt_username, prompt_passphrase
from client.auth.google_auth import google_login_flow, local_login_flow, GoogleAuthUnavailable
from client.crypto.rsa_keys import generate_rsa_keypair, public_key_to_pem
from client.crypto.hybrid_crypto import encrypt_message, decrypt_message, HybridCryptoError
from client.storage.key_store import save_private_key, load_private_key, private_key_exists
from client.sockets.socket_client import ChatSocketClient
from client.ui.chat_cli import ChatCLI

logger = logging.getLogger(__name__)


def authenticate() -> str:
    """Try Google OAuth first; fall back to local username auth."""
    try:
        username = google_login_flow(ClientConfig.SERVER_URL)
        print(f"✔ Logged in via Google as {username}")
        return username
    except GoogleAuthUnavailable as exc:
        logger.info("Google OAuth unavailable (%s); using local login.", exc)

    desired = prompt_username()
    username = local_login_flow(ClientConfig.SERVER_URL, desired)
    print(f"✔ Logged in locally as {username}")
    return username


def load_or_create_keys(username: str):
    """
    Load this user's RSA-4096 keypair from secure local storage, or
    generate + persist a brand-new one on first run.
    """
    env_passphrase = ClientConfig.KEY_PASSPHRASE.encode() if ClientConfig.KEY_PASSPHRASE else None

    if env_passphrase is None:
        # Interactive path. First check WHETHER a key exists at all --
        # this never needs a passphrase and never raises, so it safely
        # tells us which prompt to show next.
        if private_key_exists(username):
            # Existing key: ask for its passphrase, retrying on a wrong
            # one instead of crashing (a bad passphrase raises ValueError
            # from the underlying PEM decryption).
            while True:
                passphrase = prompt_passphrase(confirm=False)
                try:
                    existing = load_private_key(username, passphrase=passphrase)
                except ValueError:
                    print("✘ Incorrect passphrase, please try again.")
                    continue
                if existing is None:
                    print("✘ Could not read the stored key, please try again.")
                    continue
                return existing, existing.public_key()

        # No key on record yet: generate a brand-new one.
        print(f"No existing key found for '{username}'. Generating a new RSA-4096 keypair...")
        passphrase = prompt_passphrase(confirm=True)
        private_key, public_key = generate_rsa_keypair()
        save_private_key(username, private_key, passphrase=passphrase)
        print("✔ New keypair generated and stored securely.")
        return private_key, public_key

    # Non-interactive path (env var passphrase set)
    private_key = load_private_key(username, passphrase=env_passphrase)
    if private_key is None:
        private_key, public_key = generate_rsa_keypair()
        save_private_key(username, private_key, passphrase=env_passphrase)
        return private_key, public_key
    return private_key, private_key.public_key()


def main():
    setup_logging(ClientConfig.LOG_LEVEL)

    print("=" * 60)
    print(" E2EE Chat Client")
    print(f" Server: {ClientConfig.SERVER_URL}")
    print("=" * 60)

    # 1. Authenticate (identity only -- unrelated to E2EE keys)
    my_username = authenticate()

    # 2. Load/generate RSA-4096 identity keypair (private key never leaves this process)
    private_key, public_key = load_or_create_keys(my_username)
    public_key_pem = public_key_to_pem(public_key).decode("utf-8")

    # 3. Who do you want to chat with?
    peer_username = input("Enter the username to chat with: ").strip()
    while not peer_username or peer_username == my_username:
        peer_username = input("Enter a valid peer username: ").strip()

    ui = ChatCLI(my_username, peer_username)
    ui.print_banner()

    # 4. Connect to server + register our public key
    client = ChatSocketClient(ClientConfig.SERVER_URL, my_username)

    def on_message_received(envelope):
        # Only handle envelopes addressed to us from our current peer
        if envelope.recipient != my_username:
            return
        try:
            plaintext = decrypt_message(envelope, private_key)
            ui.add_peer_message(plaintext, envelope.timestamp, cipher_preview=envelope.ciphertext[:48] + "...")
        except HybridCryptoError as exc:
            ui.add_error(f"Failed to decrypt message from {envelope.sender}: {exc}", time.time())

    def on_system_notice(msg):
        ui.add_system(msg, time.time())

    def on_error(msg):
        ui.add_error(msg, time.time())

    client.on_message_received = on_message_received
    client.on_system_notice = on_system_notice
    client.on_error = on_error

    client.connect()
    client.register_public_key(public_key_pem)

    # 5. Fetch peer's public key (blocks briefly) + join shared room
    print(f"Fetching public key for {peer_username}...")
    try:
        peer_public_key = client.fetch_peer_public_key(peer_username, timeout=ClientConfig.KEY_FETCH_TIMEOUT_SECONDS)
    except (TimeoutError, RuntimeError) as exc:
        print(f"✖ Could not fetch {peer_username}'s public key: {exc}")
        print("  Make sure they have started their client and registered their key first.")
        sys.exit(1)

    client.join_room_with(peer_username)
    print(f"✔ Secure room established with {peer_username}. Type messages below (Ctrl+C to quit).\n")
    time.sleep(0.3)
    ui.refresh()

    # 6. Main send loop (receiving happens asynchronously via socketio callback thread)
    try:
        while True:
            text = ui.prompt_message()
            if not text:
                continue
            if text.strip().lower() in ("/quit", "/exit"):
                break

            envelope = encrypt_message(text, my_username, peer_username, peer_public_key)
            client.send_envelope(envelope)
            ui.add_self_message(text, envelope.timestamp, cipher_preview=envelope.ciphertext[:48] + "...")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        print("\nDisconnecting...")
        client.disconnect()


if __name__ == "__main__":
    main()
