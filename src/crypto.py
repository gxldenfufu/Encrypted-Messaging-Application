"""Message encryption (v2 & v3): Diffie-Hellman (X25519) then AES-256-GCM.

What happens at the start of each connection:

1. Each program draws a random private key and derives a public key
   (X25519: Elliptic-Curve Diffie-Hellman).
2. Both programs exchange their public keys. An eavesdropper can read them:
   without the private key, they are useless.
3. Each side combines ITS private key with the OTHER side's public key. Both
   obtain the exact same shared secret, which never traveled over the network.
4. HKDF derives a 256-bit AES key from this shared secret.

Each message is then encrypted with AES-GCM, which also detects any
tampering with the message in transit.

Limitation of v2: nothing verifies who owns the received public key. An active
attacker (man-in-the-middle) can perform a separate exchange with each peer,
then read and relay all messages. Keys must be authenticated (v3 adds Ed25519
signatures, out-of-band fingerprints, TOFU, and sequence-number anti-replay).
"""
import json
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import protocol
import signature

AES_KEY_SIZE = 32  # bytes, i.e., AES-256
NONCE_SIZE = 12    # standard nonce length for AES-GCM
HKDF_INFO = b"encrypted-messaging v2"  # binds the derived key to this purpose
HKDF_INFO_V3 = b"encrypted-messaging v3"


class AuthenticationError(Exception):
    """Raised when the signature of an ephemeral public key is invalid."""


class ReplayError(Exception):
    """Raised when a replayed or out-of-order message is received."""


class EncryptedSession:
    """AES-256-GCM session with sequence counters (anti-replay).

    Each outgoing message carries an incrementing sequence number (0, 1, 2...)
    passed as Additional Authenticated Data (AAD) to AES-GCM:
    - replaying an old packet is blocked by the `recv_seq` counter;
    - tampering with the `seq` field in the packet breaks the GCM tag (InvalidTag).
    """

    def __init__(self, aes_key):
        self.aes = AESGCM(aes_key)
        self.send_seq = 0
        self.recv_seq = 0

    def encrypt(self, message):
        """Encrypt `message` (dict) and return {"seq": ..., "ciphertext": ...}."""
        seq = self.send_seq
        nonce = os.urandom(NONCE_SIZE)
        aad = struct.pack("!Q", seq)
        plaintext = json.dumps(message).encode("utf-8")
        ciphertext = self.aes.encrypt(nonce, plaintext, aad)
        self.send_seq += 1
        return {"seq": seq, "ciphertext": (nonce + ciphertext).hex()}

    def decrypt(self, packet):
        """Verify the sequence number and GCM tag, then decrypt the message.

        Raises `ReplayError` if the sequence number has already been seen or is
        unexpected, or `InvalidTag` if the packet (or its sequence number) was tampered with.
        """
        seq = packet.get("seq")
        if type(seq) is not int or seq < self.recv_seq:
            raise ReplayError(f"replayed packet (seq={seq}, expected={self.recv_seq})")
        if seq > self.recv_seq:
            raise ReplayError(f"missing or out-of-order packet (seq={seq}, expected={self.recv_seq})")

        data = bytes.fromhex(packet["ciphertext"])
        nonce, ciphertext = data[:NONCE_SIZE], data[NONCE_SIZE:]
        aad = struct.pack("!Q", seq)
        plaintext = self.aes.decrypt(nonce, ciphertext, aad)

        # Only increment after cryptographic validation succeeds
        self.recv_seq += 1
        return json.loads(plaintext.decode("utf-8"))


def authenticated_key_exchange(sock, my_identity_key):
    """Diffie-Hellman (X25519) key exchange authenticated by Ed25519 signature (v3).

    Each peer signs its ephemeral X25519 public key with its Ed25519 identity key.
    Returns `(EncryptedSession, peer_identity_key_hex)` or raises
    `AuthenticationError` if the received signature is invalid.
    """
    my_private_key = X25519PrivateKey.generate()
    my_pub_hex = my_private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    protocol.send(sock, {
        "public_key": my_pub_hex,
        "identity_key": signature.public_key(my_identity_key),
        "signature": signature.sign(my_identity_key, my_pub_hex),
    })
    response = protocol.receive(sock)

    peer_pub_hex = response.get("public_key")
    peer_id_hex = response.get("identity_key")
    peer_signature = response.get("signature")
    if not signature.verify(peer_id_hex, peer_pub_hex, peer_signature):
        raise AuthenticationError("invalid Ed25519 signature during key exchange")

    peer_public_key = X25519PublicKey.from_public_bytes(bytes.fromhex(peer_pub_hex))
    shared_secret = my_private_key.exchange(peer_public_key)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=None,
        info=HKDF_INFO_V3,
    ).derive(shared_secret)
    return EncryptedSession(aes_key), peer_id_hex


def key_exchange(sock):
    """Perform a Diffie-Hellman exchange over `sock` and return an AES-GCM object
    initialized with the shared key."""
    # 1. private key: stays in memory. Public key: can be shared openly
    my_private_key = X25519PrivateKey.generate()
    my_public_key = my_private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    # 2. exchange public keys (they travel in plaintext, by design)
    protocol.send(sock, {"public_key": my_public_key.hex()})
    response = protocol.receive(sock)
    peer_public_key = X25519PublicKey.from_public_bytes(bytes.fromhex(response["public_key"]))

    # 3. my private + peer's public yields the same result as peer's private + my public
    shared_secret = my_private_key.exchange(peer_public_key)

    # 4. the raw shared secret is not uniformly random bytes;
    # HKDF derives a usable AES key from it
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=None,
        info=HKDF_INFO,
    ).derive(shared_secret)
    return AESGCM(aes_key)


def encrypt(aes, message):
    """Encrypt a message (dict) and return nonce + ciphertext in hexadecimal."""
    # A nonce must never be reused with the same key, otherwise AES-GCM
    # is broken. 12 random bytes make collisions negligible.
    nonce = os.urandom(NONCE_SIZE)
    plaintext = json.dumps(message).encode("utf-8")
    ciphertext = aes.encrypt(nonce, plaintext, None)  # appends a 16-byte auth tag
    return (nonce + ciphertext).hex()


def decrypt(aes, hex_data):
    """Inverse of encrypt(). Raises cryptography.exceptions.InvalidTag if the
    message was modified in transit or encrypted with a different key."""
    data = bytes.fromhex(hex_data)
    nonce, ciphertext = data[:NONCE_SIZE], data[NONCE_SIZE:]
    plaintext = aes.decrypt(nonce, ciphertext, None)  # verifies the tag before returning plaintext
    return json.loads(plaintext.decode("utf-8"))
