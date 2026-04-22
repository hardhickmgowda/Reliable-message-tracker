"""
packet.py - Custom UDP Packet Format for Reliable Group Notification System
============================================================================
Packet Structure (binary):
  [MAGIC:4][VERSION:1][TYPE:1][FLAGS:1][RESERVED:1]
  [SEQ_NUM:4][ACK_NUM:4][GROUP_ID:2][PAYLOAD_LEN:2]
  [SENDER_ID:16][CHECKSUM:4]
  [PAYLOAD:variable]

Total fixed header = 36 bytes
"""

import struct
import hashlib
import time
import uuid
import json
from enum import IntEnum
from dataclasses import dataclass, field
from typing import Optional

# ── Protocol Constants ──────────────────────────────────────────────
MAGIC          = b'RGNS'          # Reliable Group Notification System
VERSION        = 1
HEADER_FMT     = '!4sBBBBIIHH16sI'
HEADER_SIZE    = struct.calcsize(HEADER_FMT)   # 36 bytes
MAX_PAYLOAD    = 1400              # Stay well under Ethernet MTU
MAX_PACKET     = HEADER_SIZE + MAX_PAYLOAD
DEFAULT_PORT   = 5555
MULTICAST_GRP  = '224.1.1.1'


# ── Packet Types ────────────────────────────────────────────────────
class PktType(IntEnum):
    DATA         = 0x01   # Notification payload
    ACK          = 0x02   # Acknowledgement
    NACK         = 0x03   # Negative-ack / retransmit request
    JOIN         = 0x04   # Subscriber joins a group
    LEAVE        = 0x05   # Subscriber leaves a group
    HEARTBEAT    = 0x06   # Keep-alive probe
    HEARTBEAT_ACK= 0x07   # Keep-alive reply
    ROSTER       = 0x08   # Server broadcasts current member list
    PERF_PROBE   = 0x09   # Best-effort performance probe
    PERF_RESP    = 0x0A   # Best-effort performance response


# ── Flags ───────────────────────────────────────────────────────────
class Flags(IntEnum):
    NONE         = 0x00
    RELIABLE     = 0x01   # Sender expects ACK
    FRAGMENTED   = 0x02   # Part of a fragmented message
    LAST_FRAG    = 0x04   # Last fragment
    ENCRYPTED    = 0x08   # DTLS payload (future)
    COMPRESSED   = 0x10


# ── Packet Dataclass ────────────────────────────────────────────────
@dataclass
class Packet:
    pkt_type:    int   = PktType.DATA
    flags:       int   = Flags.NONE
    seq_num:     int   = 0
    ack_num:     int   = 0
    group_id:    int   = 0
    sender_id:   bytes = field(default_factory=lambda: b'\x00' * 16)
    payload:     bytes = b''
    timestamp:   float = field(default_factory=time.time)

    # ── Encode ───────────────────────────────────────────────────────
    def encode(self) -> bytes:
        payload = self.payload if isinstance(self.payload, bytes) else self.payload.encode()
        payload_len = len(payload)
        if payload_len > MAX_PAYLOAD:
            raise ValueError(f"Payload too large: {payload_len} > {MAX_PAYLOAD}")

        sender = self.sender_id
        if len(sender) < 16:
            sender = sender.ljust(16, b'\x00')
        elif len(sender) > 16:
            sender = sender[:16]

        header_no_csum = struct.pack(
            '!4sBBBBIIHH16s',
            MAGIC,
            VERSION,
            int(self.pkt_type),
            int(self.flags),
            0,              # reserved
            self.seq_num,
            self.ack_num,
            self.group_id,
            payload_len,
            sender,
        )
        csum = _checksum(header_no_csum + payload)
        header = header_no_csum + struct.pack('!I', csum)
        return header + payload

    # ── Decode ───────────────────────────────────────────────────────
    @staticmethod
    def decode(data: bytes) -> 'Packet':
        if len(data) < HEADER_SIZE:
            raise ValueError(f"Packet too short: {len(data)} bytes")

        (magic, version, pkt_type, flags, _reserved,
         seq_num, ack_num, group_id, payload_len,
         sender_id, checksum) = struct.unpack(HEADER_FMT, data[:HEADER_SIZE])

        if magic != MAGIC:
            raise ValueError(f"Bad magic: {magic!r}")
        if version != VERSION:
            raise ValueError(f"Unsupported version: {version}")

        payload = data[HEADER_SIZE: HEADER_SIZE + payload_len]

        # Verify checksum
        raw_no_csum = data[:HEADER_SIZE - 4]   # everything before checksum field
        expected = _checksum(raw_no_csum + payload)
        if expected != checksum:
            raise ValueError(f"Checksum mismatch: got {checksum:#010x}, expected {expected:#010x}")

        return Packet(
            pkt_type  = pkt_type,
            flags     = flags,
            seq_num   = seq_num,
            ack_num   = ack_num,
            group_id  = group_id,
            sender_id = sender_id,
            payload   = payload,
        )

    # ── Helpers ──────────────────────────────────────────────────────
    def is_reliable(self) -> bool:
        return bool(self.flags & Flags.RELIABLE)

    def payload_str(self) -> str:
        try:
            return self.payload.decode('utf-8')
        except Exception:
            return repr(self.payload)

    def payload_json(self):
        return json.loads(self.payload_str())

    def __repr__(self):
        return (f"Packet(type={PktType(self.pkt_type).name}, seq={self.seq_num}, "
                f"ack={self.ack_num}, group={self.group_id}, "
                f"flags={self.flags:#04x}, payload_len={len(self.payload)})")


# ── Utility ──────────────────────────────────────────────────────────
def _checksum(data: bytes) -> int:
    """CRC-32-like 32-bit checksum using SHA-256 truncated to 4 bytes."""
    return int.from_bytes(hashlib.sha256(data).digest()[:4], 'big')


def make_sender_id(name: str) -> bytes:
    """Create a stable 16-byte sender ID from a name string."""
    h = hashlib.md5(name.encode()).digest()   # 16 bytes
    return h


def seq_gt(a: int, b: int, window: int = 2**31) -> bool:
    """Sequence-number comparison that handles 32-bit wrap-around."""
    return ((a - b) & 0xFFFFFFFF) < window
