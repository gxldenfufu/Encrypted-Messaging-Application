# Module Demonstrations

This document provides standalone demonstration scripts to test and present each module in `src/` independently.

All commands below are run from the `src/` directory:

```bash
cd src
```

---

## 1. `protocol.py` — TCP Message Framing (4-Byte Length Prefix + JSON)

Verifies that two peers connected over a socket can send multiple back-to-back messages without them getting merged in the TCP byte stream.

```bash
python3 - <<'PY'
import socket
import protocol

sock_a, sock_b = socket.socketpair()

protocol.send(sock_a, {"from": "Alice", "text": "Message 1"})
protocol.send(sock_a, {"from": "Alice", "text": "Message 2"})

print("Received 1:", protocol.receive(sock_b))
print("Received 2:", protocol.receive(sock_b))

sock_a.close()
sock_b.close()
PY
```

**Expected output:**
```text
Received 1: {'from': 'Alice', 'text': 'Message 1'}
Received 2: {'from': 'Alice', 'text': 'Message 2'}
```

---

## 2. `signature.py` — Ed25519 Signatures, SHA-256 Fingerprints, and TOFU

Demonstrates:
1. computing a human-readable fingerprint;
2. verifying a valid signature;
3. rejecting tampered data or data signed by a different key (impersonation);
4. the **TOFU** (*Trust On First Use*) mechanism detecting a suspicious change in a contact's public key.

```bash
python3 - <<'PY'
import os
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import signature

# 1. Key generation and fingerprint
alice_key = Ed25519PrivateKey.generate()
alice_pub = signature.public_key(alice_key)
print("Alice's fingerprint       :", signature.fingerprint(alice_pub))

# 2. Signing and verification
data = "alice_x25519_public_key"
sig = signature.sign(alice_key, data)
print("Valid signature by Alice  :", signature.verify(alice_pub, data, sig))
print("Data tampered by Eve      :", signature.verify(alice_pub, "eve_key", sig))

# 3. Impersonation by Eve
eve_key = Ed25519PrivateKey.generate()
eve_pub = signature.public_key(eve_key)
fake_sig = signature.sign(eve_key, "eve_key")
print("Signed by Eve instead of A:", signature.verify(alice_pub, "eve_key", fake_sig))

# 4. TOFU check (using a temporary file)
tofu_file = os.path.join(tempfile.gettempdir(), "demo_known_keys.json")
if os.path.exists(tofu_file):
    os.remove(tofu_file)

print("1st contact with Alice    :", signature.verify_contact("Alice", alice_pub, tofu_file))
print("2nd contact with Alice    :", signature.verify_contact("Alice", alice_pub, tofu_file))
print("Eve impersonating Alice   :", signature.verify_contact("Alice", eve_pub, tofu_file))
os.remove(tofu_file)
PY
```

**Expected output:**
```text
Alice's fingerprint       : XXXX-XXXX-XXXX-XXXX
Valid signature by Alice  : True
Data tampered by Eve      : False
Signed by Eve instead of A: False
1st contact with Alice    : new
2nd contact with Alice    : ok
Eve impersonating Alice   : changed
```

---

## 3. `crypto.py` — Key Exchange, AES-256-GCM, and Anti-Replay

### 3.1. Version v2 (X25519 + AES-256-GCM without Authentication)

```bash
python3 - <<'PY'
import socket
import threading
import crypto

sock_alice, sock_bob = socket.socketpair()
result = {}
bob = threading.Thread(target=lambda: result.update(aes=crypto.key_exchange(sock_bob)))
bob.start()
aes_alice = crypto.key_exchange(sock_alice)
bob.join()
aes_bob = result["aes"]

packet = crypto.encrypt(aes_alice, {"from": "Alice", "text": "hello Bob"})
print("What a sniffer sees:", packet)
print("What Bob reads     :", crypto.decrypt(aes_bob, packet))

sock_alice.close()
sock_bob.close()
PY
```

### 3.2. Version v3 (Ed25519-Signed X25519 + `EncryptedSession` with Anti-Replay)

Demonstrates the authenticated handshake, AES-256-GCM encryption, blocking a replayed packet (`ReplayError`), and blocking a tampered sequence number (`InvalidTag` via AAD).

```bash
python3 - <<'PY'
import socket
import threading
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import crypto
import signature

alice_id_key = Ed25519PrivateKey.generate()
bob_id_key = Ed25519PrivateKey.generate()

sock_alice, sock_bob = socket.socketpair()
result = {}
bob = threading.Thread(
    target=lambda: result.update(res=crypto.authenticated_key_exchange(sock_bob, bob_id_key))
)
bob.start()
session_alice, received_bob_id = crypto.authenticated_key_exchange(sock_alice, alice_id_key)
bob.join()
session_bob, received_alice_id = result["res"]

print("Bob's fingerprint seen by Alice:", signature.fingerprint(received_bob_id))
print("Alice's fingerprint seen by Bob:", signature.fingerprint(received_alice_id))

packet = session_alice.encrypt({"from": "Alice", "text": "hello Bob"})
print("What a sniffer sees            :", packet)
print("What Bob reads                 :", session_bob.decrypt(packet))

# Replaying the same packet -> blocked by the sequence counter
try:
    session_bob.decrypt(packet)
except crypto.ReplayError as e:
    print("Replay blocked                 :", e)

# Tampering with the seq field -> blocked by AES-GCM AAD
try:
    session_bob.decrypt({"seq": 1, "ciphertext": packet["ciphertext"]})
except InvalidTag:
    print("Seq tampering blocked          : InvalidTag (invalid AAD)")

sock_alice.close()
sock_bob.close()
PY
```

---

## 4. `chat.py` and `sniffer.py` — Passive Eavesdropping Demo (Plaintext vs. Encrypted)

Requires 3 terminals (and `root` privileges for `sniffer.py` on Linux).

### Unencrypted Mode (`--plain`) — The Sniffer Reads Everything
- **Terminal 1 (sniffer):** `sudo python3 sniffer.py`
- **Terminal 2 (server):** `python3 chat.py server --plain`
- **Terminal 3 (client):** `python3 chat.py client 127.0.0.1 --plain`

The sniffer displays the full messages in plaintext (`[HH:MM] Name : text`).

### Encrypted Mode — The Sniffer Is Blind
- **Terminal 1 (sniffer):** `sudo python3 sniffer.py`
- **Terminal 2 (server):** `python3 chat.py server`
- **Terminal 3 (client):** `python3 chat.py client 127.0.0.1`

The sniffer only sees the Diffie-Hellman public key (useless without the private key) followed by unreadable encrypted payloads.
