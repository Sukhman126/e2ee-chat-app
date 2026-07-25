"""
client/utils/helpers.py

Small shared helpers for the client (logging setup, input prompts, etc).
Kept free of any crypto logic -- pure convenience utilities.
"""

import getpass
import logging

from shared.constants import LOG_FORMAT


def setup_logging(level: str = "WARNING") -> None:
    """
    Configure root logging for the client process. Kept quiet (WARNING+)
    by default so the Rich CLI stays clean; set E2EE_LOG_LEVEL=DEBUG for
    verbose crypto/socket tracing during development or a viva demo.
    """
    logging.basicConfig(level=level, format=LOG_FORMAT)


def prompt_username() -> str:
    username = input("Enter a username: ").strip()
    while not username:
        username = input("Username cannot be empty. Enter a username: ").strip()
    return username


def prompt_passphrase(confirm: bool = False) -> bytes:
    """
    Prompt (hidden input) for the passphrase used to encrypt the local
    RSA private key at rest. If `confirm` is True (first-time key
    generation), asks twice and requires a match.
    """
    while True:
        pw = getpass.getpass("Create a passphrase to protect your private key: " if confirm
                              else "Enter your private key passphrase: ")
        if not pw:
            print("Passphrase cannot be empty.")
            continue
        if confirm:
            pw2 = getpass.getpass("Confirm passphrase: ")
            if pw != pw2:
                print("Passphrases did not match, try again.")
                continue
        return pw.encode("utf-8")


def truncate(text: str, max_len: int = 60) -> str:
    """Truncate long strings (e.g. ciphertext previews) for display."""
    return text if len(text) <= max_len else text[: max_len - 3] + "..."
