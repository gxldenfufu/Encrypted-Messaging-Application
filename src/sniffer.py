"""Attack demo: passive network eavesdropping on the messaging app.

This program captures TCP packets on the messaging port across all network
interfaces and displays the messages passing through. It does not send or
modify anything. In v1 (no encryption), an attacker on the network path reads
everything. In v2/v3, they only see public keys and encrypted payloads.

Linux only, must be run as root (raw sockets require elevated privileges).
"""
import json
import socket
import struct
import sys

import protocol

PORT = 5000
ETH_P_ALL = 0x0003      # capture all protocols
LINK_TYPES = (1, 772)   # Ethernet and loopback: both have an Ethernet header
FIN = 0x01              # TCP flags
SYN = 0x02
RST = 0x04
MODULO = 2 ** 32        # TCP sequence numbers wrap around after 2^32 - 1

# one state entry per connection direction: (src_ip, src_port, dst_ip, dst_port)
streams = {}


def parse_frame(frame):
    # Ethernet (14 bytes) -> IPv4 -> TCP -> payload
    if struct.unpack("!H", frame[12:14])[0] != 0x0800:
        return None  # not IPv4
    ip = frame[14:]
    if ip[9] != 6:
        return None  # not TCP
    ip_header_len = (ip[0] & 0x0F) * 4
    # IP total length lets us ignore Ethernet trailing padding
    tcp = ip[ip_header_len:struct.unpack("!H", ip[2:4])[0]]
    src_port, dst_port, seq = struct.unpack("!HHI", tcp[:8])
    tcp_header_len = (tcp[12] >> 4) * 4
    direction = (socket.inet_ntoa(ip[12:16]), src_port, socket.inet_ntoa(ip[16:20]), dst_port)
    return direction, seq, tcp[13], tcp[tcp_header_len:]


def feed(direction, seq, flags, data):
    # Reassemble TCP segments in order. The same packet can be captured twice
    # (on loopback: once on send and once on receive), so the sequence number
    # is used to skip already-processed bytes.
    if flags & SYN:
        streams[direction] = {"expected": (seq + 1) % MODULO, "buffer": b""}
        return
    if not data:
        return
    state = streams.setdefault(direction, {"expected": seq, "buffer": b""})
    already_read = (state["expected"] - seq) % MODULO
    if already_read >= MODULO // 2:
        # segment ahead of expected: packets were missed, resync from here
        state["buffer"] = b""
        already_read = 0
    elif already_read >= len(data):
        return  # duplicate
    state["buffer"] += data[already_read:]
    state["expected"] = (seq + len(data)) % MODULO
    extract_messages(direction, state)


def end_conversation(direction):
    # FIN or RST: one peer closed the connection. Announce it only once
    # (both directions send FIN, and on loopback each packet is captured twice),
    # and only if we actually saw traffic for it.
    src_ip, src_port, dst_ip, dst_port = direction
    reverse = (dst_ip, dst_port, src_ip, src_port)
    if direction not in streams and reverse not in streams:
        return
    streams.pop(direction, None)
    streams.pop(reverse, None)
    print(f"\n[conversation ended: {src_ip}:{src_port} <-> {dst_ip}:{dst_port}]")


def extract_messages(direction, state):
    # same framing as protocol.receive: 4-byte length prefix followed by JSON
    buf = state["buffer"]
    while len(buf) >= 4:
        size = struct.unpack("!I", buf[:4])[0]
        if size > protocol.MAX_SIZE:
            buf = b""  # desynchronized stream
            break
        if len(buf) < 4 + size:
            break  # incomplete message, remainder arrives in a future packet
        display(direction, buf[:4 + size])
        buf = buf[4 + size:]
    state["buffer"] = buf


def display(direction, raw):
    src_ip, src_port, dst_ip, dst_port = direction
    print(f"\n{src_ip}:{src_port} -> {dst_ip}:{dst_port}")
    print(f"  on the wire       : {raw!r}")
    try:
        msg = json.loads(raw[4:].decode("utf-8"))
    except ValueError:
        msg = None
    if not isinstance(msg, dict):
        print("  (not a messaging app packet)")
    elif "public_key" in msg:
        print("  read in plaintext : a Diffie-Hellman public key, useless without the private key")
    elif "ciphertext" in msg:
        print("  read in plaintext : nothing, the message is encrypted")
    elif {"from", "text", "time"} <= msg.keys():
        print(f"  read in plaintext : [{msg['time']}] {msg['from']} : {msg['text']}")
    else:
        print("  (not a messaging app packet)")


port = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
try:
    capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
except PermissionError:
    sys.exit("Root privileges required: sudo python3 sniffer.py")
print(f"Listening on port {port} across all network interfaces (Ctrl+C to stop)...")

try:
    while True:
        frame, address = capture.recvfrom(1 << 17)
        if address[3] not in LINK_TYPES:
            continue
        packet = parse_frame(frame)
        if packet is None:
            continue
        direction, seq, flags, data = packet
        if port in (direction[1], direction[3]):
            feed(direction, seq, flags, data)
            if flags & (FIN | RST):
                end_conversation(direction)
except KeyboardInterrupt:
    print("\nStopped listening.")
