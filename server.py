"""
server.py - Reliable Group Notification Server
=================================================
New in v2:
  • DTLS session layer (server role) — secure encrypted delivery
  • Offline client handling:
      - Detects unreachable subscribers via ACK failure callbacks
      - Queues messages for offline clients (configurable TTL)
      - Re-delivers on reconnect (when client heartbeat resumes)
  • Live packet manipulation via ManipulatorCLI
  • Rich per-event logging with emoji indicators
  • All edge cases handled and printed clearly
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import socket
import threading
import time
import json
import logging
import argparse
import random
from collections import defaultdict, deque
from typing import Tuple, Dict, List, Optional

from common.packet      import Packet, PktType, Flags, make_sender_id, DEFAULT_PORT
from common.transport   import ReliableUDP
from common.membership  import MembershipManager
from common.dtls        import DTLSLayer, DTLS_PACKET_TYPE
from common.manipulator import PacketManipulator, ManipulatorCLI, ManipRule, ManipType

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [SERVER] %(levelname)-7s %(message)s',
    datefmt='%H:%M:%S',
)
log = logging.getLogger('server')

# ── Colours ───────────────────────────────────────────────────────────
G  = '\033[92m'; Y = '\033[93m'; R = '\033[91m'
C  = '\033[96m'; DIM = '\033[2m'; B = '\033[1m'; RST = '\033[0m'

# ── Offline queue entry ───────────────────────────────────────────────
_OFFLINE_TTL = 120   # seconds — discard queued msgs older than this


class _QueuedMsg:
    def __init__(self, group_id: int, payload: bytes, source: str):
        self.group_id  = group_id
        self.payload   = payload
        self.source    = source
        self.queued_at = time.time()

    def is_expired(self) -> bool:
        return (time.time() - self.queued_at) > _OFFLINE_TTL


# ══════════════════════════════════════════════════════════════════════
# NotificationServer
# ══════════════════════════════════════════════════════════════════════
class NotificationServer:
    def __init__(self, host: str = '0.0.0.0', port: int = DEFAULT_PORT,
                 use_dtls: bool = False,
                 manipulator: PacketManipulator = None):

        self.host      = host
        self.port      = port
        self._cli_active = False
        self.use_dtls  = use_dtls
        self.sender_id = make_sender_id('server')
        self.membership = MembershipManager()

        # Manipulator (optional)
        self.manipulator = manipulator or PacketManipulator()

        self.transport = ReliableUDP(
            local_addr = (host, port),
            sender_id  = self.sender_id,
            on_receive = self._on_receive,
        )
        # Attach manipulator to outgoing packets
        self.transport.manipulator     = self.manipulator
        self.transport.manip_direction = 'out'

        # DTLS layer (server role)
        self._dtls = None
        if use_dtls:
            self._dtls = DTLSLayer(
                transport         = self.transport,
                is_server         = True,
                on_secure_message = self._on_secure_data,
                on_event          = self._on_dtls_event,
            )

        # Offline message queues: addr_key → deque[_QueuedMsg]
        self._offline_queues: Dict[str, deque] = defaultdict(deque)
        self._oq_lock = threading.Lock()

        # Heartbeat broadcaster
        self._hb_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self._hb_thread.start()

        # Best-effort perf stats
        self._be_stats = {'sent': 0, 'recv': 0}

        self._print(f"{G}Server started on {host}:{port}"
                    f"{' | DTLS ON' if use_dtls else ''}{RST}")

    # ── Pretty print (server side) ────────────────────────────────────
    def _print(self, text: str):
        if getattr(self, "_cli_active", False):
            print(f"\r{text}")
            print("server> ", end="", flush=True)
        else:
            log.info(text.replace(chr(27) + "[92m","").replace(chr(27)+"[0m","").replace(chr(27)+"[93m","").replace(chr(27)+"[91m","").replace(chr(27)+"[96m","").replace(chr(27)+"[2m","").replace(chr(27)+"[1m","").strip())
    # ── Receive dispatcher ────────────────────────────────────────────
    def _on_receive(self, pkt: Packet, addr: Tuple):
        t = pkt.pkt_type

        # DTLS handshake / data
        if self._dtls and t == DTLS_PACKET_TYPE:
            self._dtls.handle_incoming(pkt.payload, addr, pkt.group_id)
            return

        if   t == PktType.JOIN:        self._handle_join(pkt, addr)
        elif t == PktType.LEAVE:       self._handle_leave(pkt, addr)
        elif t == PktType.HEARTBEAT:   self._handle_heartbeat(pkt, addr)
        elif t == PktType.DATA:        self._handle_data(pkt, addr)
        elif t == PktType.PERF_PROBE:  self._handle_perf_probe(pkt, addr)

    # ── Handlers ─────────────────────────────────────────────────────
    def _handle_join(self, pkt: Packet, addr: Tuple):
        try:
            info     = pkt.payload_json()
            name     = info.get('name', str(addr))
            group_id = int(info.get('group_id', pkt.group_id))
        except Exception:
            name, group_id = str(addr), pkt.group_id

        sub = self.membership.join(name, addr, pkt.sender_id, group_id)
        self._print(f"{G}✔ JOIN: {name} → group {group_id}{RST}")

        # Flush any offline queue for this subscriber
        self._flush_offline(addr)
        self._send_roster(group_id)

    def _handle_leave(self, pkt: Packet, addr: Tuple):
        sub  = self.membership.get_subscriber(addr)
        name = sub.name if sub else str(addr)
        self.membership.leave(addr, pkt.group_id)
        self._print(f"{Y}← LEAVE: {name} from group {pkt.group_id}{RST}")
        self._send_roster(pkt.group_id)

    def _handle_heartbeat(self, pkt: Packet, addr: Tuple):
        self.membership.touch(addr)
        ack = Packet(
            pkt_type=PktType.HEARTBEAT_ACK, seq_num=self.transport.next_seq(),
            ack_num=pkt.seq_num, group_id=pkt.group_id,
            sender_id=self.sender_id,
        )
        self.transport.send_unreliable(ack, addr)
        # Flush any queued messages on reconnect
        self._flush_offline(addr)

    def _handle_data(self, pkt: Packet, addr: Tuple):
        """Client sent a message; relay to group."""
        sub  = self.membership.get_subscriber(addr)
        name = sub.name if sub else str(addr)
        try:
            info = pkt.payload_json()
            msg  = info.get('msg', pkt.payload_str())
        except Exception:
            msg = pkt.payload_str()
        self._print(f"📨 DATA from {name} → group {pkt.group_id}: "
                    f"{msg[:60]}")
        self.broadcast(pkt.group_id, msg, source=name,
                       raw_payload=pkt.payload)

    def _handle_perf_probe(self, pkt: Packet, addr: Tuple):
        self._be_stats['recv'] += 1
        resp = Packet(
            pkt_type=PktType.PERF_RESP, seq_num=self.transport.next_seq(),
            ack_num=pkt.seq_num, group_id=pkt.group_id,
            sender_id=self.sender_id, payload=pkt.payload,
        )
        self.transport.send_unreliable(resp, addr)

    # ── DTLS secure data ──────────────────────────────────────────────
    def _on_secure_data(self, plaintext: bytes, peer_addr: Tuple, session):
        """Received encrypted message — decrypt and broadcast."""
        sub  = self.membership.get_subscriber(peer_addr)
        name = sub.name if sub else str(peer_addr)
        try:
            info     = json.loads(plaintext.decode())
            msg      = info.get('msg', plaintext.decode())
            group_id = info.get('group', 1)
        except Exception:
            msg, group_id = plaintext.decode(errors='replace'), 1

        self._print(f"🔐 SECURE DATA from {name} → group {group_id}: {msg[:60]}")
        self.broadcast(group_id, msg, source=name,
                       raw_payload=plaintext, secure=True)

    def _on_dtls_event(self, event: str, peer_addr: Tuple, detail: dict):
        icons = {
            'DTLS_CLIENT_HELLO':        f'{DIM}[DTLS] ← ClientHello from {peer_addr}{RST}',
            'DTLS_SERVER_HELLO':        f'{DIM}[DTLS] → ServerHello  cipher={detail.get("cipher","?")}{RST}',
            'DTLS_SESSION_ESTABLISHED': f'{C}[DTLS] ✔ Session with {peer_addr}  '
                                        f'cipher={detail.get("cipher","?")}{RST}',
            'DTLS_SESSION_REJECTED':    f'{R}[DTLS] ✗ Rejected {peer_addr}: '
                                        f'{detail.get("reason","?")}{RST}',
            'DTLS_REPLAY_DETECTED':     f'{R}[DTLS] ⚠ Replay from {peer_addr} '
                                        f'seq={detail.get("seq")}{RST}',
            'DTLS_HANDSHAKE_TIMEOUT':   f'{R}[DTLS] ⏱ Handshake timeout {peer_addr}{RST}',
        }
        self._print(icons.get(event, f'{DIM}[DTLS] {event} {peer_addr} {detail}{RST}'))

    # ── Broadcast ─────────────────────────────────────────────────────
    def broadcast(self, group_id: int, message: str, source: str = 'server',
                  raw_payload: bytes = None, reliable: bool = True,
                  secure: bool = False) -> int:
        members = self.membership.get_group_members(group_id)
        if not members:
            self._print(f"{Y}⚠  No members in group {group_id}{RST}")
            return 0

        if raw_payload is None:
            raw_payload = json.dumps({
                'msg':    message,
                'source': source,
                'ts':     time.time(),
                'group':  group_id,
            }).encode()

        sent = 0
        for sub in members:
            seq = self.transport.next_seq()
            pkt = Packet(
                pkt_type  = PktType.DATA,
                flags     = Flags.RELIABLE if reliable else Flags.NONE,
                seq_num   = seq,
                group_id  = group_id,
                sender_id = self.sender_id,
                payload   = raw_payload,
            )

            def _make_cb(sub=sub, msg=message[:30], payload=raw_payload,
                         gid=group_id):
                def _cb(seq, ok):
                    if ok:
                        sub.ack_count += 1
                        log.debug("✔ ACK from %s for '%s'", sub.name, msg)
                    else:
                        # Subscriber didn't ACK — consider offline, queue message
                        sub.miss_count += 1
                        key = f"{sub.addr[0]}:{sub.addr[1]}"
                        with self._oq_lock:
                            q = self._offline_queues[key]
                            q.append(_QueuedMsg(gid, payload, source))
                            # Trim expired entries
                            while q and q[0].is_expired():
                                q.popleft()
                        self._print(
                            f"{R}⚠  DELIVERY FAILED → {sub.name} "
                            f"(queued {len(q)} msg){RST}"
                        )
                return _cb

            self.transport.send(pkt, sub.addr, reliable=reliable,
                                callback=_make_cb())
            sent += 1

        return sent

    # ── Offline queue flush ───────────────────────────────────────────
    def _flush_offline(self, addr: Tuple):
        key = f"{addr[0]}:{addr[1]}"
        with self._oq_lock:
            q = self._offline_queues.get(key)
            if not q:
                return
            pending = list(q)
            q.clear()

        sub = self.membership.get_subscriber(addr)
        name = sub.name if sub else str(addr)
        fresh = [m for m in pending if not m.is_expired()]
        if not fresh:
            return

        self._print(f"{G}→ Flushing {len(fresh)} queued messages to {name}{RST}")
        for msg_obj in fresh:
            pkt = Packet(
                pkt_type  = PktType.DATA,
                flags     = Flags.RELIABLE,
                seq_num   = self.transport.next_seq(),
                group_id  = msg_obj.group_id,
                sender_id = self.sender_id,
                payload   = msg_obj.payload,
            )
            self.transport.send(pkt, addr, reliable=True)

    # ── Roster ────────────────────────────────────────────────────────
    def _send_roster(self, group_id: int):
        members      = self.membership.get_group_members(group_id)
        roster_data  = {
            'group_id': group_id,
            'members':  [m.to_dict() for m in members],
            'ts':       time.time(),
        }
        payload = json.dumps(roster_data).encode()
        for sub in members:
            pkt = Packet(
                pkt_type=PktType.ROSTER, seq_num=self.transport.next_seq(),
                group_id=group_id, sender_id=self.sender_id, payload=payload,
            )
            self.transport.send_unreliable(pkt, sub.addr)

    # ── Heartbeat broadcaster ─────────────────────────────────────────
    def _heartbeat_loop(self):
        while True:
            time.sleep(5)
            for sub in self.membership.all_subscribers():
                pkt = Packet(
                    pkt_type=PktType.HEARTBEAT,
                    seq_num=self.transport.next_seq(),
                    sender_id=self.sender_id,
                )
                self.transport.send_unreliable(pkt, sub.addr)

    # ── Stats ─────────────────────────────────────────────────────────
    def get_stats(self) -> dict:
        with self._oq_lock:
            queued_total = sum(len(q) for q in self._offline_queues.values())
        return {
            'transport':    self.transport.get_stats(),
            'roster':       self.membership.roster(),
            'queued_msgs':  queued_total,
            'manipulator':  self.manipulator.get_stats(),
        }

    # ── Interactive CLI ───────────────────────────────────────────────
    def run_cli(self):
        print(f"\n{B}=== RGNS Server CLI ==={RST}")
        print(f"{DIM}Commands: send <gid> <msg>  ·  roster  ·  stats  ·  "
              f"loss <pct>  ·  manip  ·  dtls  ·  offline  ·  quit{RST}\n")
        manip_cli = ManipulatorCLI(self.manipulator)

        self._cli_active = True
        while True:
            try:
                line = input("server> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not line:
                continue
            parts = line.split(None, 2)
            cmd   = parts[0].lower()

            if cmd == 'quit':
                break

            elif cmd == 'send' and len(parts) >= 3:
                gid = int(parts[1])
                n   = self.broadcast(gid, parts[2])
                print(f"  → sent to {n} subscriber(s)")

            elif cmd == 'roster':
                print(json.dumps(self.membership.roster(), indent=2, default=str))

            elif cmd == 'stats':
                print(json.dumps(self.get_stats(), indent=2, default=str))

            elif cmd == 'loss' and len(parts) >= 2:
                pct = float(parts[1])
                # Shortcut: set a simple drop rule
                self.manipulator.clear()
                if pct > 0:
                    self.manipulator.add_rule(
                        ManipRule('auto-loss', ManipType.DROP, prob=pct/100))
                print(f"  → packet loss set to {pct:.0f}%")

            elif cmd == 'manip':
                # Drop into manipulator sub-CLI
                print("  (Entering packet manipulator CLI — type 'help' or Ctrl-C to exit)")
                try:
                    manip_cli.run(prompt='  manip> ')
                except KeyboardInterrupt:
                    pass

            elif cmd == 'dtls':
                if self._dtls:
                    sessions = self._dtls.all_sessions()
                    if sessions:
                        for s in sessions:
                            print(f"  {json.dumps(s)}")
                    else:
                        print("  No DTLS sessions.")
                else:
                    print("  DTLS not enabled (start server with --dtls)")

            elif cmd == 'offline':
                with self._oq_lock:
                    for k, q in self._offline_queues.items():
                        if q:
                            print(f"  {k}: {len(q)} queued messages")
                    if not any(self._offline_queues.values()):
                        print("  No queued messages.")

            else:
                print("  Unknown command")

        log.info("Server shutting down")
        self.transport.close()


# ── Entry Point ──────────────────────────────────────────────────────
if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='RGNS Server')
    parser.add_argument('--host',  default='0.0.0.0')
    parser.add_argument('--port',  type=int, default=DEFAULT_PORT)
    parser.add_argument('--dtls',  action='store_true', help='Enable DTLS')
    parser.add_argument('--loss',  type=float, default=0.0,
                        help='Initial simulated loss %')
    args = parser.parse_args()

    manip = PacketManipulator()
    if args.loss > 0:
        manip.add_rule(ManipRule('init-loss', ManipType.DROP, prob=args.loss/100))

    srv = NotificationServer(host=args.host, port=args.port,
                             use_dtls=args.dtls, manipulator=manip)
    srv.run_cli()
