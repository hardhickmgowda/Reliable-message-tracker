"""
transport.py - Reliable UDP Transport Layer (with Packet Manipulator)
=======================================================================
Implements:
  • Sliding-window ARQ with exponential back-off retransmission + jitter
  • RTT estimation (Jacobson/Karels)
  • Duplicate detection
  • Per-packet delivery callbacks (success / failure)
  • Integrated PacketManipulator middleware hook
"""

import socket
import threading
import time
import random
import logging
from collections import defaultdict
from typing import Callable, Dict, Optional, Tuple

from common.packet import Packet, PktType, Flags, HEADER_SIZE, MAX_PACKET

log = logging.getLogger('transport')

INITIAL_RTO = 1.0
MIN_RTO     = 0.1
MAX_RTO     = 16.0
ALPHA       = 0.125
BETA        = 0.25
MAX_RETRIES = 8
RECV_BUF    = 65535


class _Pending:
    __slots__ = ('packet', 'dest', 'raw', 'sent_at', 'retries',
                 'deadline', 'rto', 'callback')

    def __init__(self, packet, dest, raw, rto, callback=None):
        self.packet   = packet
        self.dest     = dest
        self.raw      = raw
        self.rto      = rto
        self.callback = callback
        self.sent_at  = time.monotonic()
        self.retries  = 0
        self.deadline = self.sent_at + rto


class ReliableUDP:
    def __init__(self, local_addr: Tuple[str, int],
                 sender_id: bytes,
                 on_receive: Callable[[Packet, Tuple], None],
                 multicast_groups: list = None):

        self.local_addr  = local_addr
        self.sender_id   = sender_id
        self.on_receive  = on_receive

        self._seq        = random.randint(0, 0xFFFF)
        self._seq_lock   = threading.Lock()

        self._seen:      Dict[str, set]      = defaultdict(set)
        self._pending:   Dict[int, _Pending] = {}
        self._pend_lock  = threading.Lock()

        self._srtt:  Dict[str, float] = defaultdict(lambda: INITIAL_RTO)
        self._rttvar:Dict[str, float] = defaultdict(lambda: INITIAL_RTO / 2)
        self._rto:   Dict[str, float] = defaultdict(lambda: INITIAL_RTO)

        self.stats = dict(sent=0, recv=0, retransmit=0,
                          ack_sent=0, ack_recv=0, lost=0, duplicate=0)
        self._stats_lock = threading.Lock()

        # Pluggable manipulator (set externally after construction)
        # manip_direction: 'out' | 'in' | 'both'
        self.manipulator     = None
        self.manip_direction = 'out'

        # Event log — ring buffer, thread-safe
        from collections import deque as _deque
        self._events  = _deque(maxlen=500)
        self._ev_lock = threading.Lock()

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECV_BUF)
        self._sock.bind(local_addr)

        if multicast_groups:
            import struct as _s
            for grp in multicast_groups:
                mreq = _s.pack('4sL', socket.inet_aton(grp), socket.INADDR_ANY)
                self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)

        self._running      = True
        self._recv_thread  = threading.Thread(target=self._recv_loop,  daemon=True)
        self._retry_thread = threading.Thread(target=self._retry_loop, daemon=True)
        self._recv_thread.start()
        self._retry_thread.start()
        log.info("ReliableUDP listening on %s:%d", *local_addr)

    # ── Public API ───────────────────────────────────────────────────
    def next_seq(self) -> int:
        with self._seq_lock:
            self._seq = (self._seq + 1) & 0xFFFFFFFF
            return self._seq

    def send(self, packet: Packet, dest: Tuple[str, int],
             reliable: bool = True, callback=None) -> int:
        if packet.seq_num == 0:
            packet.seq_num = self.next_seq()
        packet.sender_id = self.sender_id
        if reliable:
            packet.flags |= Flags.RELIABLE

        raw  = packet.encode()
        sent = [False]

        def _do_send(data, dst):
            try:
                self._sock.sendto(data, dst)
                sent[0] = True
            except OSError:
                pass

        if self.manipulator and self.manip_direction in ('out', 'both'):
            self.manipulator.process(raw, self.local_addr, dest, _do_send)
        else:
            _do_send(raw, dest)

        with self._stats_lock:
            self.stats['sent'] += 1

        if reliable:
            key   = f"{dest[0]}:{dest[1]}"
            entry = _Pending(packet, dest, raw, self._rto[key], callback)
            with self._pend_lock:
                self._pending[packet.seq_num] = entry

        self._log_event('SEND', packet.seq_num, self.local_addr, dest,
                        f"type={PktType(packet.pkt_type).name} reliable={reliable}")
        return packet.seq_num

    def send_unreliable(self, packet: Packet, dest: Tuple[str, int]) -> int:
        return self.send(packet, dest, reliable=False)

    def close(self):
        self._running = False
        try:
            self._sock.close()
        except Exception:
            pass

    def get_stats(self) -> dict:
        with self._stats_lock:
            return dict(self.stats)

    def get_events(self, last_n: int = 50) -> list:
        """Return the last N transport events as formatted strings."""
        with self._ev_lock:
            events = list(self._events)
        return events[-last_n:]

    def _log_event(self, kind: str, seq: int, src, dst, detail: str = ''):
        ts  = time.strftime('%H:%M:%S')
        src_s = f"{src[0]}:{src[1]}" if src else '-'
        dst_s = f"{dst[0]}:{dst[1]}" if dst else '-'
        line  = f"[{ts}] {kind:<14s} seq={seq:<8d} {src_s}→{dst_s}  {detail}"
        with self._ev_lock:
            self._events.append(line)

    # ── Receive loop ─────────────────────────────────────────────────
    def _recv_loop(self):
        while self._running:
            try:
                data, addr = self._sock.recvfrom(MAX_PACKET)
            except OSError:
                break

            if self.manipulator and self.manip_direction in ('in', 'both'):
                dispatched = []

                def _deliver(d, _dst, _a=addr):
                    dispatched.append((d, _a))

                kept = self.manipulator.process(data, addr, self.local_addr, _deliver)
                if not kept and not dispatched:
                    continue
                for d, a in dispatched:
                    self._dispatch(d, a)
                if not dispatched and kept:
                    self._dispatch(data, addr)
            else:
                self._dispatch(data, addr)

    def _dispatch(self, data: bytes, addr: Tuple):
        try:
            pkt = Packet.decode(data)
        except Exception as e:
            log.debug("Decode error from %s: %s", addr, e)
            return

        with self._stats_lock:
            self.stats['recv'] += 1

        if pkt.pkt_type == PktType.ACK:
            self._handle_ack(pkt, addr)
        elif pkt.pkt_type == PktType.NACK:
            self._handle_nack(pkt, addr)
        else:
            self._handle_data(pkt, addr)

    def _handle_data(self, pkt: Packet, addr: Tuple):
        key = f"{addr[0]}:{addr[1]}"
        if pkt.seq_num in self._seen[key]:
            with self._stats_lock:
                self.stats['duplicate'] += 1
            self._log_event('DUPLICATE', pkt.seq_num, addr, self.local_addr,
                            'duplicate suppressed')
            if pkt.is_reliable():
                self._send_ack(pkt, addr)
            return
        self._seen[key].add(pkt.seq_num)
        if len(self._seen[key]) > 512:
            self._seen[key] = set(list(self._seen[key])[-256:])
        if pkt.is_reliable():
            self._send_ack(pkt, addr)
        try:
            self.on_receive(pkt, addr)
        except Exception as e:
            log.exception("on_receive error: %s", e)

    def _handle_ack(self, pkt: Packet, addr: Tuple):
        with self._pend_lock:
            entry = self._pending.pop(pkt.ack_num, None)
        if entry is None:
            return
        with self._stats_lock:
            self.stats['ack_recv'] += 1
        rtt = time.monotonic() - entry.sent_at
        self._update_rtt(f"{addr[0]}:{addr[1]}", rtt)
        self._log_event('ACK', pkt.ack_num, addr, self.local_addr,
                        f"rtt={rtt*1000:.1f}ms retries={entry.retries}")
        if entry.callback:
            try:
                entry.callback(pkt.ack_num, True)
            except Exception:
                pass

    def _handle_nack(self, pkt: Packet, addr: Tuple):
        with self._pend_lock:
            entry = self._pending.get(pkt.ack_num)
        if entry:
            self._retransmit(entry)

    def _send_ack(self, orig: Packet, dest: Tuple):
        ack = Packet(
            pkt_type=PktType.ACK, flags=Flags.NONE,
            seq_num=self.next_seq(), ack_num=orig.seq_num,
            group_id=orig.group_id, sender_id=self.sender_id,
        )
        self._sock.sendto(ack.encode(), dest)
        with self._stats_lock:
            self.stats['ack_sent'] += 1

    # ── Retry loop ───────────────────────────────────────────────────
    def _retry_loop(self):
        while self._running:
            time.sleep(0.05)
            now  = time.monotonic()
            dead = []
            with self._pend_lock:
                items = list(self._pending.items())
            for seq, entry in items:
                if now < entry.deadline:
                    continue
                if entry.retries >= MAX_RETRIES:
                    dead.append(seq)
                    with self._stats_lock:
                        self.stats['lost'] += 1
                    log.warning("LOST seq=%d to %s after %d retries",
                                seq, entry.dest, entry.retries)
                    self._log_event('LOST', seq, self.local_addr, entry.dest,
                                    f"after {entry.retries} retries — packet declared lost")
                    if entry.callback:
                        try:
                            entry.callback(seq, False)
                        except Exception:
                            pass
                else:
                    self._retransmit(entry)
            with self._pend_lock:
                for seq in dead:
                    self._pending.pop(seq, None)

    def _retransmit(self, entry: _Pending):
        entry.retries  += 1
        entry.rto       = min(entry.rto * 2 * (1 + random.uniform(-0.1, 0.1)), MAX_RTO)
        entry.sent_at   = time.monotonic()
        entry.deadline  = entry.sent_at + entry.rto
        try:
            self._sock.sendto(entry.raw, entry.dest)
        except OSError:
            return
        with self._stats_lock:
            self.stats['retransmit'] += 1
        self._log_event('RETX', entry.packet.seq_num, self.local_addr, entry.dest,
                        f"attempt={entry.retries} rto={entry.rto:.3f}s")
        log.info("↩  Retransmit seq=%d → %s (attempt=%d rto=%.3fs)",
                 entry.packet.seq_num, entry.dest, entry.retries, entry.rto)

    def _update_rtt(self, key: str, rtt: float):
        if self._srtt[key] == INITIAL_RTO:
            self._srtt[key]   = rtt
            self._rttvar[key] = rtt / 2
        else:
            err = rtt - self._srtt[key]
            self._srtt[key]   += ALPHA * err
            self._rttvar[key] += BETA * (abs(err) - self._rttvar[key])
        self._rto[key] = max(MIN_RTO,
                             min(MAX_RTO, self._srtt[key] + 4 * self._rttvar[key]))
