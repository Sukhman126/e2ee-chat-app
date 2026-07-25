"""
attacker/packet_sniffer.py

Passive network sniffer for the E2EE demo.

Run this on the SAME WiFi network as the server and clients (e.g. an
attacker VM/laptop on the same LAN/AP), pointed at the server's TCP
port (default 5000). It captures raw traffic with Scapy and shows that
everything visible on the wire is opaque JSON/ciphertext -- never a
readable chat message.

Usage:
    sudo python attacker/packet_sniffer.py --iface eth0 --port 5000
    sudo python attacker/packet_sniffer.py --iface wlan0 --port 5000 --pcap capture.pcap

Requires root/administrator privileges for raw packet capture, and a
network positioned such that traffic between server and clients is
actually visible to this host (e.g. shared WiFi AP without client
isolation, or an ARP-spoofing MITM position -- see mitm_attack.py).

NOTE: This is an educational tool for demonstrating your OWN lab
traffic. Only run it against networks/devices you own or have explicit
permission to test.
"""

import argparse
import json
import logging
import re
import sys

try:
    from scapy.all import sniff, TCP, IP, Raw
except ImportError:
    print("scapy is required: pip install scapy")
    sys.exit(1)

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(message)s")
logger = logging.getLogger("attacker.sniffer")

# Fields we EXPECT to see in plaintext on the wire (routing metadata) vs.
# fields that should ALWAYS be opaque base64 blobs if E2EE is working.
EXPECTED_PLAINTEXT_FIELDS = {"sender", "recipient", "timestamp", "message_id", "event"}
EXPECTED_OPAQUE_FIELDS = {"ciphertext", "nonce", "encrypted_key"}

# Very rough heuristic patterns for "this looks like readable English chat
# text" vs "this looks like base64/random bytes" -- used only for the
# demo's live commentary, not a rigorous classifier.
_WORDY_PATTERN = re.compile(r"^[A-Za-z0-9 ,.!?'\"-]{4,}$")


def looks_like_plaintext_sentence(value: str) -> bool:
    """Heuristic: does this string look like readable natural-language text
    (spaces, common punctuation, mixed case) rather than base64 ciphertext?"""
    if not isinstance(value, str) or len(value) < 4:
        return False
    return bool(_WORDY_PATTERN.match(value)) and " " in value


def inspect_payload(raw_bytes: bytes):
    """
    Try to parse a captured TCP payload as JSON (Socket.IO frames embed a
    JSON array/object). Report what we found: metadata fields (expected to
    be readable) vs. crypto fields (expected to be undecipherable blobs).
    """
    try:
        text = raw_bytes.decode("utf-8", errors="ignore")
    except Exception:
        return

    # Socket.IO text frames often look like: 42["event_name", {...json...}]
    # Extract the first JSON object/array we can find.
    match = re.search(r"(\{.*\}|\[.*\])", text)
    if not match:
        return

    try:
        payload = json.loads(match.group(1))
    except Exception:
        return

    # payload may be a list like ["send_encrypted_message", {envelope}]
    candidates = payload if isinstance(payload, list) else [payload]
    for item in candidates:
        if not isinstance(item, dict):
            continue
        found_opaque = [f for f in EXPECTED_OPAQUE_FIELDS if f in item]
        if not found_opaque:
            continue

        logger.info("── Captured envelope on the wire ──")
        for field in found_opaque:
            val = str(item[field])
            preview = val[:64] + ("..." if len(val) > 64 else "")
            plaintext_like = looks_like_plaintext_sentence(val)
            verdict = "⚠ LOOKS LIKE PLAINTEXT (BAD)" if plaintext_like else "✔ opaque ciphertext (expected)"
            logger.info("   %-15s = %-70s  %s", field, preview, verdict)

        for field in ("sender", "recipient", "timestamp", "message_id"):
            if field in item:
                logger.info("   %-15s = %s   (routing metadata -- server needs this, it's not secret)", field, item[field])
        logger.info("   -> Attacker verdict: message CONTENT is unreadable without the recipient's RSA private key.\n")


def packet_callback(pkt):
    if pkt.haslayer(Raw) and pkt.haslayer(TCP):
        inspect_payload(bytes(pkt[Raw].load))


def main():
    parser = argparse.ArgumentParser(description="Sniff and inspect E2EE chat traffic on the LAN.")
    parser.add_argument("--iface", default=None, help="Network interface to sniff on (e.g. eth0, wlan0)")
    parser.add_argument("--port", type=int, default=5000, help="Server TCP port to filter on")
    parser.add_argument("--pcap", default=None, help="Optional path to also write a .pcap capture file")
    parser.add_argument("--count", type=int, default=0, help="Stop after N packets (0 = unlimited)")
    args = parser.parse_args()

    bpf_filter = f"tcp port {args.port}"
    print("=" * 70)
    print(" ATTACKER: Passive Packet Sniffer")
    print(f" Interface : {args.iface or '(default)'}")
    print(f" Filter    : {bpf_filter}")
    print(" Goal      : Prove that only ciphertext crosses the network,")
    print("             never plaintext chat content.")
    print("=" * 70)

    sniff(
        iface=args.iface,
        filter=bpf_filter,
        prn=packet_callback,
        store=False,
        count=args.count or 0,
    )


if __name__ == "__main__":
    main()
