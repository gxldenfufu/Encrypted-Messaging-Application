# Encrypted Messaging — v3

Two programs connect over TCP and exchange end-to-end encrypted messages:

- Diffie-Hellman key exchange (X25519), where each ephemeral key is signed
  with its owner's Ed25519 identity key;
- AES-256-GCM for every message, with an authenticated sequence number
  blocking replay attacks;
- short fingerprint of the peer's public key, and TOFU: the key is saved on
  first contact and an alert is displayed if it ever changes.

Implementation details are explained at the top of `crypto.py` and `signature.py`.

Python 3 and the `cryptography` library:

```
pip install cryptography
```

(on Arch Linux: `sudo pacman -S python-cryptography`)

## Running

From the `src/` directory, terminal 1:

```
python3 chat.py server
```

Terminal 2:

```
python3 chat.py client 127.0.0.1
```

Across two different machines: replace `127.0.0.1` with the IP address of the listening machine.

Each program asks for your name at startup, displays your fingerprint and your
contact's fingerprint. Compare them out-of-band (e.g., in person or by voice)
on first contact. Type `/quit` to exit.

Identity keys and known contact keys are stored in `keys/` (one file per
username, so Alice and Bob can run on the same machine). This directory must
not be pushed to the repository.

## Demo Options

Must be passed on **both** sides:

| Option | Version | What happens |
| --- | --- | --- |
| `--plain` | v1 | no encryption: the sniffer reads everything |
| `--v2` | v2 | encrypted, but public keys are not authenticated |
| (none) | v3 | signed key exchange, fingerprint, TOFU, and anti-replay |

```
python3 chat.py server --plain
python3 chat.py client 127.0.0.1 --plain
```

A v3 peer rejects a peer that does not sign its key (v2):
the connection is immediately terminated.

## Files

- `chat.py`: startup, connection, sending and receiving messages
- `protocol.py`: message framing (JSON prefixed with its 4-byte length)
- `crypto.py`: Diffie-Hellman key exchange (plain or signed), AES-GCM, anti-replay
- `signature.py`: Ed25519 identity key, fingerprint, TOFU
- `sniffer.py`: attack demo, passive network eavesdropping

## Attack Demo: Passive Network Eavesdropping

`sniffer.py` captures packets on port 5000 and prints the messages passing through.
It sends nothing. With `--plain` it reads every message; without it, it only sees
public keys and encrypted payloads. Linux only, requires root privileges.

Terminal 3, started before the chat:

```
sudo python3 sniffer.py
```

The sniffer must be able to observe the packets: run it on the same machine as
the chat (all over `127.0.0.1`), or on either of the two machines.

## Known Limitation

TOFU trusts the key seen on the very first contact: if an active attacker is
already sitting in the middle during that first connection, their key is the one
saved. Only comparing fingerprints out-of-band detects this scenario.
