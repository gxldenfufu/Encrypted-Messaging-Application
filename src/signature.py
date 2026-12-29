"""Digital signatures (Ed25519), fingerprints, and TOFU to authenticate exchanges.

Each program holds a persistent Ed25519 identity key:
- the private key stays local (permissions 0600) and is used to sign the
  ephemeral Diffie-Hellman (X25519) key sent at the start of a connection;
- the public key is transmitted to the peer to verify the signature;
- the short SHA-256 fingerprint allows verifying identity out-of-band;
- the known-keys file (TOFU: Trust On First Use) detects any suspicious
  change of a peer's public key on subsequent connections.
"""
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


def load_key(path):
    """Load the Ed25519 private key from `path`, or generate a new one."""
    if os.path.exists(path):
        with open(path, "rb") as f:
            return Ed25519PrivateKey.from_private_bytes(f.read())
    key = Ed25519PrivateKey.generate()
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    # Create directly with 0600 permissions (only the owner can read the key)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    return key


def public_key(private_key):
    """Return the corresponding public key in hexadecimal (32 bytes)."""
    return private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def sign(private_key, data):
    """Sign `data` (str) and return the signature in hexadecimal."""
    return private_key.sign(data.encode("utf-8")).hex()


def verify(pub_key_hex, data, signature_hex):
    """Return True if the signature matches `data` (str) and `pub_key_hex`."""
    try:
        pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_key_hex))
        pub_key.verify(bytes.fromhex(signature_hex), data.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError, TypeError, AttributeError):
        return False


def fingerprint(pub_key_hex):
    """Return a short, human-readable SHA-256 fingerprint of a public key."""
    h = hashlib.sha256(bytes.fromhex(pub_key_hex)).hexdigest()[:16].upper()
    return "-".join(h[i:i + 4] for i in range(0, len(h), 4))


def verify_contact(name, pub_key_hex, file_path="known_keys.json"):
    """Verify a public key using TOFU (Trust On First Use).

    Returns:
    - "new"     : first contact, the key is saved in `file_path`;
    - "ok"      : the key matches the one already stored for `name`;
    - "changed" : the key changed compared to the stored one (MITM warning).
    """
    if os.path.exists(file_path):
        with open(file_path, "r", encoding="utf-8") as f:
            known_keys = json.load(f)
    else:
        known_keys = {}

    if name not in known_keys:
        known_keys[name] = pub_key_hex
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(known_keys, f, indent=2)
        return "new"

    if known_keys[name] == pub_key_hex:
        return "ok"
    return "changed"
