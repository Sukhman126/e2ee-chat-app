# 🔒 E2EE Chat App — End-to-End Encrypted Chat over an Unsecured WiFi Network

A demonstration-grade, production-style **End-to-End Encrypted (E2EE)** chat application.
It proves — live, on a real WiFi network — that a **relay server** and a **network attacker**
can see the traffic between two chat clients and still learn **nothing about the message
content**, only routing metadata (who talked to whom, when).

```
1 Server (blind relay)  +  2 Clients (do all the crypto)  +  1 Attacker (sniffs the wire)
```

---

## 1. How It Works (Architecture)

```
 ┌────────────┐        register public key            ┌──────────────────┐        register public key        ┌────────────┐
 │  Client A  │ ───────────────────────────────────►  │                  │ ◄───────────────────────────────  │  Client B  │
 │  (Alice)   │                                       │   Flask + Socket │                                   │  (Bob)     │
 │            │ ◄─────────── ciphertext only ──────── │      IO Server   │ ─────────── ciphertext only ────► │            │
 └────────────┘        (relay, never decrypts)        └──────────────────┘                                   └────────────┘
        ▲                                                                                                            ▲
        │  RSA-4096 private key never leaves client                                          RSA-4096 private key never leaves client
        │
        └── AES-256-GCM session key generated fresh per message, wrapped with recipient's RSA public key

                                    📡  Attacker (same WiFi) sniffs all of the above
                                        → sees only base64 ciphertext + routing metadata
                                        → attempts decryption → fails (proven in attacker/analysis.py)
```

**Server responsibilities (and ONLY these):**
- Authenticate users (Google OAuth, or local username fallback)
- Store and serve **public keys only** (SQLite `users` table)
- Relay opaque encrypted JSON "envelopes" between two clients via Socket.IO rooms
- **Never** imports any decryption code — there is no private-key logic anywhere in `server/`

**Client responsibilities:**
- Generate and locally store an RSA-4096 identity keypair (private key via OS `keyring`)
- Encrypt every outgoing message with hybrid crypto (fresh AES-256-GCM key wrapped in
  recipient's RSA-4096 public key)
- Decrypt incoming envelopes with the local private key
- Reject stale/replayed or tampered messages

---

## 2. Folder Structure

```
e2ee-chat-app/
├── server/            # Flask + SocketIO relay (public keys + ciphertext ONLY)
│   ├── app.py             # entrypoint
│   ├── config.py
│   ├── routes/             # REST: auth, key lookup
│   ├── sockets/             # SocketIO event handlers (the relay logic)
│   ├── models/              # SQLite user/public-key data access
│   ├── utils/                # public-key PEM validation
│   └── database/              # SQLite schema/connection
├── client/            # Everything crypto-related lives here
│   ├── app.py              # entrypoint (CLI chat client)
│   ├── config.py
│   ├── auth/                 # Google OAuth + local login
│   ├── crypto/                 # RSA-4096, AES-256-GCM, hybrid orchestration
│   ├── storage/                  # OS keyring-backed private key storage
│   ├── sockets/                    # Socket.IO client wrapper
│   ├── ui/                          # Rich terminal chat UI
│   └── utils/                        # logging/prompt helpers
├── attacker/           # WiFi eavesdropper toolkit (for the live demo)
│   ├── packet_sniffer.py   # Scapy passive sniffer — proves ciphertext-only visibility
│   ├── mitm_attack.py      # ARP-spoof MITM repositioning (lab use only)
│   └── analysis.py         # offline entropy/decryption-attempt report
├── shared/             # Common constants, wire format, small crypto helpers
├── requirements.txt
└── README.md
```

---

## 3. Setup Instructions

### Prerequisites
- Python 3.10+
- All machines (server, 2 clients, attacker) on the **same WiFi/LAN**
- Linux/macOS recommended for the attacker box (raw packet capture); Scapy needs
  admin/root privileges

### Install

```bash
git clone <this-repo>   # or unzip the provided project folder
cd e2ee-chat-app
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

> **Linux keyring note:** the `keyring` library needs a Secret Service provider
> (GNOME Keyring / KWallet) to store the RSA private key in the OS credential store.
> If none is available (e.g. a bare server/VM), the app **automatically falls back**
> to a passphrase-encrypted PEM file in `~/.e2ee_chat_demo/`, with a clear warning
> printed to the console.

### Optional: Google OAuth
To enable "Sign in with Google" instead of the local-username fallback:
1. Create OAuth credentials in Google Cloud Console (Desktop app type).
2. Download `client_secret.json` into the directory you run `client/app.py` from
   (or set `GOOGLE_CLIENT_SECRET_FILE` to its path).
3. On the **server**, set env vars `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.

If not configured, everything works fine with local usernames — this is the
recommended path for a quick classroom/lab demo.

---

## 4. Network Configuration (Local IP / LAN Demo)

For the "real WiFi network" demo you need the **server's LAN IP address**, not `127.0.0.1`.

1. On the server machine, find its local IP:
   - Linux/macOS: `ip addr` or `ifconfig` (look for something like `192.168.1.23`)
   - Windows: `ipconfig` (look for "IPv4 Address")
2. Start the server (it binds to `0.0.0.0` by default, i.e. all interfaces):
   ```bash
   python server/app.py
   ```
3. On **each client machine**, point at the server's LAN IP:
   ```bash
   export E2EE_SERVER_URL="http://192.168.1.23:5000"   # Windows: set E2EE_SERVER_URL=...
   python client/app.py
   ```
4. On the **attacker machine** (same WiFi/AP), sniff traffic to that IP/port:
   ```bash
   sudo python attacker/packet_sniffer.py --iface wlan0 --port 5000
   ```

> If your WiFi AP has **client isolation** enabled (common on public/corporate WiFi),
> passive sniffing between two other clients won't see anything. Use
> `attacker/mitm_attack.py` to actively reposition traffic through the attacker
> machine via ARP spoofing (lab/own-network use only — see the safety notes in that file).

---

## 5. Execution Steps (Full Demo Script)

Open **4 terminals** (or 4 machines on the same WiFi):

**Terminal 1 — Server**
```bash
python server/app.py
```

**Terminal 2 — Client A (Alice)**
```bash
export E2EE_SERVER_URL="http://<server-ip>:5000"
python client/app.py
# choose local username: alice
# first run: generate + set a passphrase for your RSA-4096 key
# enter peer username: bob
```

**Terminal 3 — Client B (Bob)**
```bash
export E2EE_SERVER_URL="http://<server-ip>:5000"
python client/app.py
# choose local username: bob
# peer username: alice
```

Now type messages in either client — they appear decrypted on the other side,
with a live ciphertext preview shown under each message.

**Terminal 4 — Attacker**
```bash
sudo python attacker/packet_sniffer.py --iface <your-nic> --port 5000
```
Watch it print each intercepted envelope: readable `sender`/`recipient`/`timestamp`
metadata, but `ciphertext`/`nonce`/`encrypted_key` as opaque base64 blobs it flags
as "✔ opaque ciphertext (expected)".

**Offline analysis (optional, after saving captured envelopes to JSON):**
```bash
python attacker/analysis.py --input captured_envelopes.json
```
This runs entropy analysis, naive-decoding attempts, and a real (failing)
AES-GCM decryption attempt with a forged key — producing a short report proving
confidentiality and integrity both hold.

---

## 6. Security Features Implemented

| Feature | Where | Purpose |
|---|---|---|
| RSA-4096 keypair | `client/crypto/rsa_keys.py` | Long-lived identity key, used only to wrap AES keys (OAEP padding) |
| AES-256-GCM | `client/crypto/aes_handler.py` | Fast, authenticated bulk encryption; fresh key **per message** |
| Hybrid orchestration | `client/crypto/hybrid_crypto.py` | Combines RSA + AES into the full encrypt/decrypt flow |
| GCM auth tag | built into AES-GCM | Integrity + authenticity — tampering causes decryption to fail, not silently corrupt |
| AAD binding | `hybrid_crypto._associated_data` | Binds sender/recipient identity into the auth tag so envelopes can't be relabeled |
| Timestamp + UUID | `shared/message_format.py` | Replay-attack mitigation (freshness window + unique `message_id`) |
| OS keyring storage | `client/storage/key_store.py` | Private key never touches disk in plaintext (falls back to passphrase-encrypted file) |
| Public-key validation | `server/utils/key_manager.py` | Server sanity-checks PEM structure without ever needing the private key |
| Blind relay | `server/sockets/chat_socket.py` | No `cryptography` import, no private key, anywhere on the server |

---

## 7. Threat Model

**In scope / defended against:**
- **Passive network eavesdropper** (attacker sniffing the same WiFi): sees only
  ciphertext + routing metadata. Cannot recover plaintext without a client's RSA
  private key.
- **Curious/compromised relay server**: server operator (or anyone who breaches the
  server) sees only public keys and ciphertext — never plaintext, never private keys.
- **Active on-path attacker (MITM via ARP spoofing)**: can reposition traffic through
  themselves, but still only observes the same ciphertext. AES-GCM's authentication
  tag also prevents them from tampering with messages undetected.
- **Replay attacks**: old captured envelopes are rejected outside the freshness
  window (`MESSAGE_FRESHNESS_WINDOW_SECONDS`).
- **Tampering**: any bit-flip in ciphertext, nonce, or the bound sender/recipient
  AAD causes AES-GCM's tag check to fail — decryption raises an error rather than
  returning corrupted data.

**Out of scope (explicitly NOT defended against, by design of this demo):**
- **Endpoint compromise**: if an attacker has code execution on Alice's or Bob's
  machine, they can read plaintext directly from memory/keyring — E2EE cannot
  protect against a compromised endpoint.
- **Key-exchange authentication / MITM key substitution**: this demo's server hands
  out whichever public key was last registered for a username. A real product needs
  **key verification** (e.g. Signal-style safety numbers / fingerprint comparison)
  so Alice can confirm she really got *Bob's* key and not an attacker's substituted
  key. This is flagged as a known limitation below.
- **Metadata privacy**: sender, recipient, and timing are visible to the server and
  network attacker by necessity (the server needs them to route messages). This is
  a relay-architecture limitation, not a bug — true metadata privacy needs
  additional techniques (mixnets, onion routing) outside this project's scope.
- **Denial of service**: no rate limiting/anti-flood protections are implemented.
- **Forward secrecy across the RSA identity key**: a fresh AES key is used per
  message (so compromising one message's key doesn't expose others), but if the
  long-term RSA private key itself is later stolen, an attacker who *also* recorded
  historical ciphertext can decrypt past AES keys. A production system would use
  an ephemeral key-agreement protocol (e.g. X3DH/Double Ratchet, as in Signal) for
  full forward secrecy — noted as a natural extension of this project.

---

## 8. Viva / Presentation Talking Points

Use these to explain the project confidently in a demo or oral exam:

1. **"Why hybrid encryption instead of pure RSA or pure AES?"**
   RSA is slow and has strict message-size limits — unsuitable for encrypting
   arbitrary-length chat text directly. AES is fast but needs a shared secret.
   Hybrid encryption gets the best of both: RSA solves *key distribution*
   (asymmetric), AES does the *actual bulk encryption* (symmetric, fast).

2. **"Why generate a new AES key for every message instead of reusing one?"**
   Limits blast radius (compromising one message's key doesn't expose others),
   and trivially avoids nonce-reuse issues with GCM, since key+nonce pairs are
   never repeated.

3. **"Why AES-GCM specifically, not AES-CBC + separate HMAC?"**
   GCM is an AEAD cipher — it gives confidentiality *and* integrity/authenticity
   in one pass, with a built-in authentication tag. It's simpler and less
   error-prone than manually combining encryption and HMAC (a classic source of
   real-world implementation bugs like padding-oracle attacks).

4. **"How do you prove the server never sees plaintext?"**
   Structurally: `server/` has no `cryptography` decryption imports and no
   private-key code anywhere. Empirically: run the attacker's sniffer against
   the server's own traffic — even the server's logs show only
   `"Relaying opaque envelope ... server cannot read it"`.

5. **"What happens if an attacker tampers with a captured message and replays it?"**
   Two independent defenses catch it: (a) the AES-GCM auth tag fails if a single
   bit is altered, since sender/recipient are bound in as associated data; (b) the
   timestamp + freshness window rejects anything replayed outside a short window,
   and the `message_id` UUID gives protocol room for de-duplication.

6. **"What's the biggest limitation of this design?"**
   No authenticated key verification — a server that's compromised or malicious
   at registration time could hand out a substituted public key to enable a MITM
   at the *key-exchange* step (not the crypto itself). Signal-style fingerprint
   verification is the standard fix, and is called out explicitly as future work.

7. **"Where is the private key stored, and why does that matter?"**
   In the OS-native credential store via `keyring` (Keychain/Credential
   Locker/Secret Service), never as a plaintext file. This matters because a
   private key sitting in a plaintext file is trivially exfiltrated by anything
   with filesystem read access; OS keystores add access control and, on most
   platforms, encryption at rest tied to the user's login.

---

## 9. Screenshots Guidance (for your report/demo)

Capture these for a compelling before/after story:

1. **Server terminal** — startup banner + a `Relaying opaque envelope ...` log line.
2. **Client A and Client B terminals side-by-side** — a live conversation with the
   Rich UI, showing plaintext on screen plus the "↳ wire ciphertext: ..." preview line.
3. **Attacker sniffer terminal** — mid-capture, showing the `⚠`/`✔` verdict lines
   proving fields are opaque.
4. **Attacker analysis report** — the entropy + forged-key decryption attempt output,
   ending in "Confidentiality and integrity both hold."
5. *(Optional, advanced)* **Wireshark** capture filtered on the server's port, with
   a packet's TCP payload expanded to visually show the base64 ciphertext fields.

---

## 10. Running Tests / Quick Sanity Check

A minimal manual smoke test without any UI, useful for grading/CI:

```bash
python3 - <<'EOF'
from client.crypto.rsa_keys import generate_rsa_keypair, public_key_to_pem, pem_to_public_key
from client.crypto.hybrid_crypto import encrypt_message, decrypt_message

alice_priv, alice_pub = generate_rsa_keypair()
bob_priv, bob_pub = generate_rsa_keypair()

envelope = encrypt_message("test message", "alice", "bob", bob_pub)
print("plaintext:", decrypt_message(envelope, bob_priv))
EOF
```

---

## 11. Disclaimer

This project is built for **educational / academic demonstration** purposes
(security coursework, viva demos, portfolio projects). The attacker tooling in
`attacker/` (packet sniffing, ARP spoofing) must only be run against networks
and devices you own or are explicitly authorized to test. Do not run it against
shared, public, or third-party networks.
