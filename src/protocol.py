"""Message framing format exchanged between the two programs.

Each message is a dictionary serialized to JSON, prefixed with its length
encoded on 4 bytes. TCP sends a raw byte stream without message boundaries:
the length prefix lets the receiver know where one message ends and the next begins.
"""
import json
import struct

MAX_SIZE = 1024 * 1024  # 1 MB, to reject abnormally large messages


def send(sock, message):
    data = json.dumps(message).encode("utf-8")
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_exact(sock, n):
    # recv() may return fewer bytes than requested, so we loop until all n bytes arrive
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        data += chunk
    return data


def receive(sock):
    size = struct.unpack("!I", recv_exact(sock, 4))[0]
    if size > MAX_SIZE:
        raise ConnectionError(f"message too large ({size} bytes)")
    return json.loads(recv_exact(sock, size).decode("utf-8"))
