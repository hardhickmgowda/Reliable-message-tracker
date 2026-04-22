"""
dtls.py - Simulated DTLS Session Layer
========================================
Implements a realistic DTLS-like handshake and session model over UDP:

  DTLS Handshake (TLS 1.3-inspired):
    Client → Server : CLIENT_HELLO  (random nonce, supported ciphers)
    Server → Client : SERVER_HELLO  (chosen cipher, server nonce, session_id)
    Server → Client : SERVER_DONE
    Client → Server : CLIENT_FINISH (HMAC verify data)
    Server → Client : SESSION_ACK   (session confirmed)

  After handshake:
    - All DATA packets carry ENCRYPTED flag in header
    - Payload is XOR-cipher-encrypted with derived session key (simulated)
    - 4-byte per-frame sequence prevents replay attacks

  Edge cases handled:
    - Handshake timeout with event callback
    - Session expiry forces re-handshake
    - Unknown session → SESSION_REJECT
    - Replay attack detection via seen-sequence window
"""

import os
import hashlib
import hmac as _hmac
import struct
import time
import threading
import logging
import json
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple, Callable
from enum import IntEnum

log = logging.getLogger('dtls')

# ── DTLS message sub-type codes (first byte of payload) ──────────────
class DTLSMsg(IntEnum):
    CLIENT_HELLO   = 0x10
    SERVER_HELLO   = 0x11
    SERVER_DONE    = 0x12
    CLIENT_FINISH  = 0x13
    SESSION_ACK    = 0x14
    SESSION_REJECT = 0x15
    ALERT          = 0x16
    DATA_FRAME     = 0xFF   # encrypted application data

DTLS_PACKET_TYPE   = 0x20   # value used in Packet.pkt_type for DTLS frames
DTLS_TIMEOUT       = 5.0    # seconds before handshake declared failed
SESSION_LIFETIME   = 3600   # seconds
KEY_LEN            = 32


# ── Session ──────────────────────────────────────────────────────────
@dataclass
class DTLSSession:
    peer_addr:   Tuple[str, int]
    session_id:  bytes
    key:         bytes
    cipher:      str   = "SIM-AES-128-GCM"
    established: float = field(default_factory=time.time)
    last_used:   float = field(default_factory=time.time)
    send_seq:    int   = 0
    recv_seq:    int   = 0
    seen_seqs:   set   = field(default_factory=set)

    def is_valid(self) -> bool:
        return (time.time() - self.established) < SESSION_LIFETIME

    def touch(self):
        self.last_used = time.time()

    def next_send_seq(self) -> int:
        self.send_seq += 1
        return self.send_seq

    def check_replay(self, seq: int) -> bool:
        """True = packet is fresh; False = replay, drop it."""
        if seq in self.seen_seqs:
            return False
        self.seen_seqs.add(seq)
        if len(self.seen_seqs) > 1000:
            self.seen_seqs = set(list(self.seen_seqs)[-500:])
        return True

    def to_dict(self) -> dict:
        return {
            'session_id': self.session_id.hex()[:16] + '…',
            'cipher':     self.cipher,
            'peer':       f"{self.peer_addr[0]}:{self.peer_addr[1]}",
            'age_s':      round(time.time() - self.established, 1),
            'send_seq':   self.send_seq,
            'recv_seq':   self.recv_seq,
        }


# ── Simulated crypto helpers ──────────────────────────────────────────
def _derive_key(client_nonce: bytes, server_nonce: bytes,
                psk: bytes = b'RGNS-PSK-2024') -> bytes:
    """HKDF-SHA256 (simplified) — deterministic from both nonces + PSK."""
    ikm = client_nonce + server_nonce + psk
    prk = _hmac.new(b'RGNS-SALT-v1', ikm, hashlib.sha256).digest()
    okm = _hmac.new(prk, b'RGNS-SESSION-KEY\x01', hashlib.sha256).digest()
    return okm[:KEY_LEN]

def _xor_crypt(data: bytes, key: bytes, seq: int) -> bytes:
    """Simulated stream cipher: XOR with SHA-256-based keystream."""
    seq_b = struct.pack('>I', seq & 0xFFFFFFFF)
    ks    = b''
    blk   = b'\x00'
    while len(ks) < len(data):
        blk = hashlib.sha256(key + seq_b + blk).digest()
        ks += blk
    return bytes(b ^ k for b, k in zip(data, ks))


def _addr_key(addr: Tuple[str, int]) -> str:
    return f"{addr[0]}:{addr[1]}"


# ── DTLSLayer ────────────────────────────────────────────────────────
class DTLSLayer:
    """
    Manages DTLS sessions for all peers.
    on_event(event_name, peer_addr, detail_dict) → for demo/display callbacks.
    on_secure_message(plaintext, peer_addr, session)  → application data.
    """

    def __init__(self, transport,
                 is_server: bool,
                 on_secure_message: Callable,
                 on_event: Callable = None):
        self.transport          = transport
        self.is_server          = is_server
        self.on_secure_message  = on_secure_message
        self.on_event           = on_event or (lambda *a: None)

        self._sessions:   Dict[str, DTLSSession] = {}
        self._handshakes: Dict[str, dict]         = {}
        self._lock        = threading.RLock()

        log.info("[DTLS] Layer ready (role=%s)", 'SERVER' if is_server else 'CLIENT')

    # ── Public API ───────────────────────────────────────────────────
    def send_secure(self, peer_addr: Tuple[str, int], plaintext: bytes,
                    group_id: int = 0):
        """Encrypt and send. Triggers handshake if session missing."""
        key     = _addr_key(peer_addr)
        with self._lock:
            session = self._sessions.get(key)

        if session is None or not session.is_valid():
            if not self.is_server:
                self._start_handshake(peer_addr, group_id, queued=plaintext)
            return

        self._encrypt_and_send(peer_addr, plaintext, session, group_id)

    def handle_incoming(self, payload: bytes, peer_addr: Tuple[str, int],
                        group_id: int = 0):
        """Dispatch raw DTLS-layer payload received from transport."""
        if not payload:
            return
        mt = payload[0]
        body = payload[1:]

        dispatch = {
            DTLSMsg.CLIENT_HELLO:   self._on_client_hello,
            DTLSMsg.SERVER_HELLO:   self._on_server_hello,
            DTLSMsg.SERVER_DONE:    self._on_server_done,
            DTLSMsg.CLIENT_FINISH:  self._on_client_finish,
            DTLSMsg.SESSION_ACK:    self._on_session_ack,
            DTLSMsg.SESSION_REJECT: self._on_session_reject,
            DTLSMsg.ALERT:          self._on_alert,
            DTLSMsg.DATA_FRAME:     self._on_data_frame,
        }
        handler = dispatch.get(mt)
        if handler:
            handler(body, peer_addr, group_id)
        else:
            log.debug("[DTLS] Unknown message type 0x%02x from %s", mt, peer_addr)

    def get_session(self, peer_addr: Tuple) -> Optional[DTLSSession]:
        return self._sessions.get(_addr_key(peer_addr))

    def all_sessions(self) -> list:
        with self._lock:
            return [s.to_dict() for s in self._sessions.values()]

    def invalidate(self, peer_addr: Tuple):
        key = _addr_key(peer_addr)
        with self._lock:
            self._sessions.pop(key, None)
        self.on_event('SESSION_INVALIDATED', peer_addr, {})

    # ── Client-side handshake ─────────────────────────────────────────
    def _start_handshake(self, peer_addr: Tuple, group_id: int,
                         queued: bytes = None):
        key   = _addr_key(peer_addr)
        nonce = os.urandom(16)
        ciphers = ['SIM-AES-128-GCM', 'SIM-CHACHA20-POLY1305']

        with self._lock:
            if key in self._handshakes:
                return   # already in progress
            self._handshakes[key] = {
                'state':        'HELLO_SENT',
                'client_nonce': nonce,
                'peer_addr':    peer_addr,
                'group_id':     group_id,
                'queued':       queued,
                'started':      time.time(),
            }

        body = bytes([DTLSMsg.CLIENT_HELLO]) + json.dumps({
            'nonce':   nonce.hex(),
            'ciphers': ciphers,
            'version': 'DTLS-SIM-1.0',
        }).encode()
        self._raw_send(peer_addr, body, group_id)

        self.on_event('DTLS_CLIENT_HELLO', peer_addr,
                      {'nonce': nonce.hex()[:8] + '…', 'ciphers': ciphers})
        log.info("[DTLS] → CLIENT_HELLO to %s", peer_addr)

        timer = threading.Timer(DTLS_TIMEOUT, self._on_timeout, args=(key,))
        timer.daemon = True
        timer.start()

    def _on_server_hello(self, body: bytes, peer_addr: Tuple, group_id: int):
        key = _addr_key(peer_addr)
        hs  = self._handshakes.get(key)
        if not hs or hs['state'] != 'HELLO_SENT':
            return
        try:
            info         = json.loads(body)
            server_nonce = bytes.fromhex(info['nonce'])
            cipher       = info['cipher']
            session_id   = bytes.fromhex(info['session_id'])
        except Exception as e:
            log.warning("[DTLS] Bad SERVER_HELLO: %s", e)
            return

        hs.update({
            'server_nonce': server_nonce,
            'session_id':   session_id,
            'key':          _derive_key(hs['client_nonce'], server_nonce),
            'cipher':       cipher,
            'state':        'HELLO_RECV',
        })
        self.on_event('DTLS_SERVER_HELLO', peer_addr,
                      {'cipher': cipher, 'session': session_id.hex()[:8] + '…'})
        log.info("[DTLS] ← SERVER_HELLO from %s  cipher=%s", peer_addr, cipher)

    def _on_server_done(self, body: bytes, peer_addr: Tuple, group_id: int):
        key = _addr_key(peer_addr)
        hs  = self._handshakes.get(key)
        if not hs or hs['state'] != 'HELLO_RECV':
            return

        verify = _hmac.new(
            hs['key'],
            b'client-finished:' + hs['session_id'],
            hashlib.sha256,
        ).hexdigest()

        body = bytes([DTLSMsg.CLIENT_FINISH]) + json.dumps({
            'session_id':  hs['session_id'].hex(),
            'verify_data': verify,
        }).encode()
        self._raw_send(peer_addr, body, group_id)
        hs['state'] = 'FINISH_SENT'

        self.on_event('DTLS_CLIENT_FINISH', peer_addr,
                      {'verify': verify[:16] + '…'})
        log.info("[DTLS] → CLIENT_FINISH to %s", peer_addr)

    def _on_session_ack(self, body: bytes, peer_addr: Tuple, group_id: int):
        key = _addr_key(peer_addr)
        hs  = self._handshakes.get(key)
        if not hs:
            return

        session = DTLSSession(
            peer_addr  = peer_addr,
            session_id = hs.get('session_id', os.urandom(16)),
            key        = hs.get('key', os.urandom(KEY_LEN)),
            cipher     = hs.get('cipher', 'SIM-AES-128-GCM'),
        )
        with self._lock:
            self._sessions[key] = session
            self._handshakes.pop(key, None)

        self.on_event('DTLS_SESSION_ESTABLISHED', peer_addr, session.to_dict())
        log.info("[DTLS] ✔ Session established (client) with %s", peer_addr)

        if hs.get('queued'):
            self._encrypt_and_send(peer_addr, hs['queued'], session,
                                   hs.get('group_id', 0))

    # ── Server-side handshake ─────────────────────────────────────────
    def _on_client_hello(self, body: bytes, peer_addr: Tuple, group_id: int):
        try:
            info         = json.loads(body)
            client_nonce = bytes.fromhex(info['nonce'])
            ciphers      = info.get('ciphers', ['SIM-AES-128-GCM'])
        except Exception as e:
            log.warning("[DTLS] Bad CLIENT_HELLO: %s", e)
            return

        key          = _addr_key(peer_addr)
        server_nonce = os.urandom(16)
        session_id   = os.urandom(16)
        chosen       = ciphers[0]
        derived_key  = _derive_key(client_nonce, server_nonce)

        with self._lock:
            self._handshakes[key] = {
                'state':        'HELLO_RECV',
                'client_nonce': client_nonce,
                'server_nonce': server_nonce,
                'session_id':   session_id,
                'key':          derived_key,
                'cipher':       chosen,
                'peer_addr':    peer_addr,
                'group_id':     group_id,
            }

        self.on_event('DTLS_CLIENT_HELLO', peer_addr,
                      {'cipher_chosen': chosen,
                       'session': session_id.hex()[:8] + '…'})
        log.info("[DTLS] ← CLIENT_HELLO from %s  choosing cipher=%s",
                 peer_addr, chosen)

        # SERVER_HELLO
        self._raw_send(peer_addr,
            bytes([DTLSMsg.SERVER_HELLO]) + json.dumps({
                'nonce':      server_nonce.hex(),
                'cipher':     chosen,
                'session_id': session_id.hex(),
            }).encode(), group_id)

        # SERVER_DONE
        self._raw_send(peer_addr,
            bytes([DTLSMsg.SERVER_DONE]) + b'{}', group_id)

        self.on_event('DTLS_SERVER_HELLO', peer_addr,
                      {'cipher': chosen, 'session': session_id.hex()[:8] + '…'})

    def _on_client_finish(self, body: bytes, peer_addr: Tuple, group_id: int):
        key = _addr_key(peer_addr)
        hs  = self._handshakes.get(key)
        if not hs:
            self._raw_send(peer_addr,
                bytes([DTLSMsg.SESSION_REJECT]) +
                b'{"reason":"unknown-session"}', group_id)
            self.on_event('DTLS_SESSION_REJECTED', peer_addr,
                          {'reason': 'unknown-session'})
            return

        try:
            info   = json.loads(body)
            verify = info.get('verify_data', '')
        except Exception:
            verify = ''

        expected = _hmac.new(
            hs['key'],
            b'client-finished:' + hs['session_id'],
            hashlib.sha256,
        ).hexdigest()

        if not _hmac.compare_digest(verify, expected):
            self._raw_send(peer_addr,
                bytes([DTLSMsg.SESSION_REJECT]) +
                b'{"reason":"verify-failed"}', group_id)
            self.on_event('DTLS_SESSION_REJECTED', peer_addr,
                          {'reason': 'verify-failed'})
            log.warning("[DTLS] CLIENT_FINISH verify FAILED from %s", peer_addr)
            return

        session = DTLSSession(
            peer_addr  = peer_addr,
            session_id = hs['session_id'],
            key        = hs['key'],
            cipher     = hs['cipher'],
        )
        with self._lock:
            self._sessions[key] = session
            self._handshakes.pop(key, None)

        self._raw_send(peer_addr,
            bytes([DTLSMsg.SESSION_ACK]) + json.dumps({
                'session_id': hs['session_id'].hex(),
                'cipher':     hs['cipher'],
            }).encode(), group_id)

        self.on_event('DTLS_SESSION_ESTABLISHED', peer_addr, session.to_dict())
        log.info("[DTLS] ✔ Session established (server) with %s", peer_addr)

    # ── Encrypted data exchange ───────────────────────────────────────
    def _encrypt_and_send(self, peer_addr: Tuple, plaintext: bytes,
                          session: DTLSSession, group_id: int):
        seq        = session.next_send_seq()
        ciphertext = _xor_crypt(plaintext, session.key, seq)
        frame      = bytes([DTLSMsg.DATA_FRAME]) + struct.pack('>I', seq) + ciphertext
        self._raw_send(peer_addr, frame, group_id)
        session.touch()
        log.debug("[DTLS] → DATA_FRAME seq=%d to %s (%d bytes encrypted)",
                  seq, peer_addr, len(ciphertext))

    def _on_data_frame(self, body: bytes, peer_addr: Tuple, group_id: int):
        if len(body) < 4:
            return
        seq        = struct.unpack('>I', body[:4])[0]
        ciphertext = body[4:]
        key        = _addr_key(peer_addr)

        with self._lock:
            session = self._sessions.get(key)

        if session is None:
            self._raw_send(peer_addr,
                bytes([DTLSMsg.SESSION_REJECT]) +
                b'{"reason":"no-session"}', group_id)
            self.on_event('DTLS_SESSION_REJECTED', peer_addr,
                          {'reason': 'no-session'})
            return

        if not session.check_replay(seq):
            self.on_event('DTLS_REPLAY_DETECTED', peer_addr, {'seq': seq})
            log.warning("[DTLS] Replay detected seq=%d from %s — dropped", seq, peer_addr)
            return

        plaintext = _xor_crypt(ciphertext, session.key, seq)
        session.recv_seq = seq
        session.touch()
        self.on_secure_message(plaintext, peer_addr, session)

    # ── Misc handlers ────────────────────────────────────────────────
    def _on_session_reject(self, body: bytes, peer_addr: Tuple, group_id: int):
        try:
            reason = json.loads(body).get('reason', '?')
        except Exception:
            reason = '?'
        self.on_event('DTLS_SESSION_REJECTED', peer_addr, {'reason': reason})
        log.warning("[DTLS] Session rejected by %s: %s", peer_addr, reason)
        # Invalidate any pending handshake
        with self._lock:
            self._handshakes.pop(_addr_key(peer_addr), None)

    def _on_alert(self, body: bytes, peer_addr: Tuple, group_id: int):
        try:
            info = json.loads(body)
        except Exception:
            info = {}
        self.on_event('DTLS_ALERT', peer_addr, info)

    def _on_timeout(self, addr_key: str):
        hs = self._handshakes.get(addr_key)
        if hs:
            self.on_event('DTLS_HANDSHAKE_TIMEOUT',
                          hs.get('peer_addr', ('?', 0)), {})
            log.warning("[DTLS] Handshake timeout for key=%s", addr_key)
            with self._lock:
                self._handshakes.pop(addr_key, None)

    def _raw_send(self, peer_addr: Tuple, payload: bytes, group_id: int):
        from common.packet import Packet, Flags
        pkt = Packet(
            pkt_type  = DTLS_PACKET_TYPE,
            flags     = Flags.RELIABLE | Flags.ENCRYPTED,
            seq_num   = self.transport.next_seq(),
            group_id  = group_id,
            sender_id = self.transport.sender_id,
            payload   = payload,
        )
        self.transport.send(pkt, peer_addr, reliable=True)
