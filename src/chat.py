import os
import socket
import sys
import threading
import time

from cryptography.exceptions import InvalidTag

import crypto
import protocol
import signature

PORT = 5000


def receive_messages(sock, mode, key):
    while True:
        try:
            packet = protocol.receive(sock)
        except ConnectionError:
            print("[peer disconnected]")
            os._exit(0)
        try:
            if mode == "plain":
                msg = packet  # message arrives as-is
            elif mode == "v2":
                msg = crypto.decrypt(key, packet["ciphertext"])
            else:
                msg = key.decrypt(packet)  # also verifies sequence number
        except InvalidTag:
            print("[message rejected: tampered in transit or encrypted with another key]")
            continue
        except crypto.ReplayError as error:
            print(f"[message rejected: {error}]")
            continue
        print(f"[{msg['time']}] {msg['from']} : {msg['text']}")


def send_message(sock, mode, key, message):
    if mode == "plain":
        packet = message
    elif mode == "v2":
        packet = {"ciphertext": crypto.encrypt(key, message)}
    else:
        packet = key.encrypt(message)  # {"seq": ..., "ciphertext": ...}
    protocol.send(sock, packet)


def v3_handshake(sock, name):
    """Signed key exchange, followed by peer identity verification (TOFU)."""
    # One file per user: Alice and Bob can run on the same machine
    prefix = os.path.join("keys", "".join(c for c in name if c.isalnum()) or "me")
    my_identity_key = signature.load_key(prefix + ".key")
    print(f"Your fingerprint: {signature.fingerprint(signature.public_key(my_identity_key))}")

    try:
        session, peer_identity_key = crypto.authenticated_key_exchange(sock, my_identity_key)
    except crypto.AuthenticationError as error:
        sys.exit(f"[ALERT] {error}: connection terminated")

    # Names are already sent encrypted
    send_message(sock, "v3", session, {"name": name})
    peer_name = session.decrypt(protocol.receive(sock))["name"]
    print(f"Fingerprint of your contact {peer_name}: {signature.fingerprint(peer_identity_key)}")

    status = signature.verify_contact(peer_name, peer_identity_key, prefix + "_contacts.json")
    if status == "new":
        print(f"First contact: saved {peer_name}'s key, compare your fingerprints out-of-band.")
    elif status == "ok":
        print(f"Recognized key: this is indeed {peer_name}.")
    else:
        print(f"[ALERT] {peer_name}'s key has changed: possible man-in-the-middle attack!")
        if input("Continue anyway? (y/n) ") != "y":
            sys.exit("Connection terminated")
    return session


# Demo options, to be passed on BOTH sides:
#   --plain : v1, no encryption (sniffer reads everything)
#   --v2    : encrypted, but public keys are not authenticated
# Without flag: v3, signed key exchange (Ed25519), TOFU, and anti-replay
mode = "v3"
for option in ("--plain", "--v2"):
    if option in sys.argv:
        sys.argv.remove(option)
        mode = option[2:]

name = input("Your name: ")

if sys.argv[1] == "server":
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", PORT))
    server.listen(1)
    print(f"Waiting on port {PORT}...")
    sock, address = server.accept()
    print(f"{address[0]} connected")
else:
    sock = socket.socket()
    sock.connect((sys.argv[2], PORT))
    print("Connected")

if mode == "plain":
    key = None
    print("Mode --plain: messages are sent WITHOUT encryption")
elif mode == "v2":
    key = crypto.key_exchange(sock)
    print("Mode --v2: encrypted messages (AES-256-GCM), UNAUTHENTICATED keys")
else:
    key = v3_handshake(sock, name)
    print("Encrypted messages (AES-256-GCM), verified identity, anti-replay active")

threading.Thread(target=receive_messages, args=(sock, mode, key), daemon=True).start()
print("Type your messages (/quit to exit)")

while True:
    text = input()
    if text == "/quit":
        break
    send_message(sock, mode, key, {"from": name, "text": text, "time": time.strftime("%H:%M")})

sock.close()
