"""
client.py - Reliable Group Notification Subscriber (v2)
========================================================
New in v2:
  - Clean display: receivers see ONLY "HH:MM:SS SenderName: message"
  - DTLS optional encrypted transport
  - Offline/reconnect handling
  - Self-echo filtering
  - Duplicate suppression
  - Edge cases: server down at startup, mid-session restart, wrong group
  - events command: transport-level packet event log
  - perf command: reliable vs best-effort comparison table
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
import statistics
from typing import List, Tuple, Optional

from common.packet    import Packet, PktType, Flags, make_sender_id, DEFAULT_PORT
from common.transport import ReliableUDP

logging.basicConfig(level=logging.WARNING,
    format='%(asctime)s [%(name)s] %(levelname)s %(message)s', datefmt='%H:%M:%S')

_COLORS = ['\033[92m','\033[94m','\033[95m','\033[96m','\033[93m','\033[91m']
_RST = '\033[0m'; _BOLD = '\033[1m'; _DIM = '\033[2m'
_color_map = {}; _color_idx = [0]

def _color_for(name):
    if name not in _color_map:
        _color_map[name] = _COLORS[_color_idx[0] % len(_COLORS)]
        _color_idx[0] += 1
    return _color_map[name]


class NotificationClient:
    def __init__(self, name, server_addr, local_port=0, groups=None,
                 simulate_loss_pct=0.0, use_dtls=False,
                 dtls_psk=b'rgns-default-psk', verbose=False):
        self.name          = name
        self.server_addr   = server_addr
        self.groups        = list(groups or [1])
        self.simulate_loss = simulate_loss_pct
        self.sender_id     = make_sender_id(name + str(local_port) + str(time.time()))
        self.verbose       = verbose
        self._color        = _color_for(name)
        self._server_alive = True
        self._reconnect_t  = None

        self._dtls = None
        if use_dtls:
            from common.dtls import DTLSLayer, DTLS_PACKET_TYPE
            self._dtls_pkt_type = DTLS_PACKET_TYPE

        self.transport = ReliableUDP(
            local_addr=('0.0.0.0', local_port),
            sender_id=self.sender_id,
            on_receive=self._on_receive,
        )

        # Attach DTLS layer after transport is created (needs transport reference)
        if use_dtls:
            from common.dtls import DTLSLayer, DTLS_PACKET_TYPE
            self._dtls = DTLSLayer(
                transport         = self.transport,
                is_server         = False,
                on_secure_message = self._on_secure_message,
                on_event          = self._on_dtls_event,
            )

        self._messages   = []
        self._msg_lock   = threading.Lock()
        self._shown_seqs = set()
        self._perf_store = {}
        self._perf_rtts  = []
        self._perf_lock  = threading.Lock()
        self._recv_extra = None

        if use_dtls and self._dtls:
            # Trigger handshake by attempting to send a probe
            # DTLSLayer will auto-start ClientHello
            self._dtls.send_secure(server_addr, b'{"probe":true}', group_id=0)
            time.sleep(1.0)  # give handshake time to complete

        threading.Thread(target=self._heartbeat_loop, daemon=True).start()

        for gid in self.groups:
            self._send_join(gid)

        print(f"{self._color}{_BOLD}[{name}]{_RST} "
              f"Joined groups {self.groups} on {server_addr[0]}:{server_addr[1]}"
              f"{'  🔒DTLS' if use_dtls else ''}")

    def _raw_send(self, data, dest):
        try: self.transport._sock.sendto(data, dest)
        except OSError: pass

    def _on_secure_message(self, plaintext: bytes, peer_addr, session):
        """Called by DTLSLayer when an encrypted message is decrypted."""
        try:
            pkt = Packet.decode(plaintext)
            self._on_receive(pkt, peer_addr)
        except Exception:
            pass

    def _on_dtls_event(self, event: str, peer_addr, detail: dict):
        if self.verbose:
            print(f"\r  [DTLS] {event}  {detail}")
            print(f"{self.name}> ", end='', flush=True)

    def _send_join(self, group_id):
        payload = json.dumps({'name': self.name, 'group_id': group_id}).encode()
        pkt = Packet(pkt_type=PktType.JOIN, flags=Flags.RELIABLE,
                     seq_num=self.transport.next_seq(),
                     group_id=group_id, sender_id=self.sender_id, payload=payload)
        def _cb(seq, ok):
            if ok: self._server_alive = True
            else:  self._server_alive = False; self._start_reconnect()
        self.transport.send(pkt, self.server_addr, callback=_cb)

    def leave(self, group_id):
        if group_id not in self.groups:
            print(f"  Not in group {group_id}"); return
        pkt = Packet(pkt_type=PktType.LEAVE, flags=Flags.RELIABLE,
                     seq_num=self.transport.next_seq(),
                     group_id=group_id, sender_id=self.sender_id)
        self.transport.send(pkt, self.server_addr)
        self.groups.remove(group_id)
        print(f"  Left group {group_id}")

    def send(self, message, group_id=None, reliable=True):
        gid = group_id if group_id is not None else self.groups[0]
        if gid not in self.groups:
            print(f"  Not a member of group {gid}"); return
        payload = json.dumps({'msg': message, 'from': self.name,
                              'ts': time.time(), 'group': gid}).encode()
        pkt = Packet(pkt_type=PktType.DATA,
                     flags=Flags.RELIABLE if reliable else Flags.NONE,
                     seq_num=self.transport.next_seq(),
                     group_id=gid, sender_id=self.sender_id, payload=payload)
        self.transport.send(pkt, self.server_addr, reliable=reliable)

    def _on_receive(self, pkt, addr):
        if self.simulate_loss and random.random() < self.simulate_loss / 100:
            return
        self._server_alive = True
        if self._recv_extra:
            self._recv_extra(pkt, addr)

        # Route DTLS frames to the DTLS layer
        if self._dtls and pkt.pkt_type == getattr(self, '_dtls_pkt_type', None):
            self._dtls.handle_incoming(pkt.payload, addr, pkt.group_id)
            return

        if pkt.pkt_type == PktType.DATA:
            self._handle_data(pkt)
        elif pkt.pkt_type == PktType.ROSTER:
            if self.verbose:
                try:
                    r = pkt.payload_json()
                    names = [m['name'] for m in r.get('members', [])]
                    print(f"  {_DIM}[roster g{r['group_id']}]: {names}{_RST}")
                except Exception: pass
        elif pkt.pkt_type == PktType.HEARTBEAT:
            ack = Packet(pkt_type=PktType.HEARTBEAT_ACK,
                         seq_num=self.transport.next_seq(), ack_num=pkt.seq_num,
                         group_id=pkt.group_id, sender_id=self.sender_id)
            self.transport.send_unreliable(ack, addr)
        elif pkt.pkt_type == PktType.PERF_RESP:
            with self._perf_lock:
                t = self._perf_store.pop(pkt.ack_num, None)
            if t is not None:
                self._perf_rtts.append((time.monotonic() - t) * 1000)

    def _handle_data(self, pkt):
        # De-duplicate
        if pkt.seq_num in self._shown_seqs:
            return
        self._shown_seqs.add(pkt.seq_num)
        if len(self._shown_seqs) > 1024:
            self._shown_seqs = set(list(self._shown_seqs)[-512:])

        try:
            info   = pkt.payload_json()
            msg    = info.get('msg', pkt.payload_str())
            sender = info.get('from', info.get('source', '?'))
            ts     = info.get('ts', 0)
            group  = info.get('group', pkt.group_id)
        except Exception:
            msg, sender, ts, group = pkt.payload_str(), '?', time.time(), pkt.group_id

        # Filter own echo
        if sender == self.name:
            return

        lag_ms = (time.time() - ts) * 1000 if ts else 0
        with self._msg_lock:
            self._messages.append({'seq': pkt.seq_num, 'msg': msg,
                                   'sender': sender, 'group': group,
                                   'lag_ms': lag_ms, 'at': time.time()})

        # ── CLEAN OUTPUT: timestamp + coloured name + message ONLY ─────
        c   = _color_for(sender)
        now = time.strftime('%H:%M:%S')
        print(f"\r{_DIM}[{now}]{_RST} {c}{_BOLD}{sender}{_RST}: {msg}")
        print(f"{self.name}> ", end='', flush=True)

    def _heartbeat_loop(self):
        while True:
            time.sleep(4)
            for gid in list(self.groups):
                pkt = Packet(pkt_type=PktType.HEARTBEAT,
                             seq_num=self.transport.next_seq(),
                             group_id=gid, sender_id=self.sender_id)
                self.transport.send_unreliable(pkt, self.server_addr)

    def _start_reconnect(self):
        if self._reconnect_t and self._reconnect_t.is_alive():
            return
        self._reconnect_t = threading.Thread(target=self._reconnect_loop, daemon=True)
        self._reconnect_t.start()

    def _reconnect_loop(self):
        delay = 2.0
        print(f"\r{self._color}[{self.name}]{_RST} ⚠ Server unreachable – retrying...")
        while not self._server_alive:
            time.sleep(delay); delay = min(delay * 1.5, 30)
            for gid in list(self.groups):
                self._send_join(gid)
        print(f"\r{self._color}[{self.name}]{_RST} ✓ Reconnected")

    def run_performance_comparison(self, count=40):
        gid = self.groups[0]
        self._perf_rtts = []
        be_recv, be_rtts = 0, []
        be_store = {}

        def _hook(pkt, addr):
            nonlocal be_recv
            if pkt.pkt_type == PktType.PERF_RESP:
                t = be_store.pop(pkt.ack_num, None)
                if t is not None:
                    be_rtts.append((time.monotonic() - t) * 1000)
                    be_recv += 1

        self._recv_extra = _hook
        for _ in range(count):
            pl  = json.dumps({'probe': True}).encode()
            pkt = Packet(pkt_type=PktType.PERF_PROBE, seq_num=self.transport.next_seq(),
                         group_id=gid, sender_id=self.sender_id, payload=pl)
            be_store[pkt.seq_num] = time.monotonic()
            self.transport.send_unreliable(pkt, self.server_addr)
            time.sleep(0.025)
        time.sleep(1.5)
        self._recv_extra = None

        rel_acked, rel_rtts = 0, []
        evs = []
        for i in range(count):
            pl  = json.dumps({'reliable_probe': i}).encode()
            pkt = Packet(pkt_type=PktType.PERF_PROBE, flags=Flags.RELIABLE,
                         seq_num=self.transport.next_seq(),
                         group_id=gid, sender_id=self.sender_id, payload=pl)
            t0  = time.monotonic()
            ev  = threading.Event(); evs.append(ev)
            def _cb(seq, ok, t0=t0, ev=ev):
                nonlocal rel_acked
                if ok: rel_rtts.append((time.monotonic()-t0)*1000); rel_acked += 1
                ev.set()
            self.transport.send(pkt, self.server_addr, reliable=True, callback=_cb)
            time.sleep(0.025)
        deadline = time.monotonic() + 10
        for ev in evs:
            ev.wait(timeout=max(0, deadline - time.monotonic()))

        bl = 100*(count-be_recv)/max(count,1)
        rl = 100*(count-rel_acked)/max(count,1)
        print(f"\n{'─'*54}")
        print(f"  {'Metric':<26} {'Best-Effort':>12} {'Reliable':>12}")
        print(f"{'─'*54}")
        print(f"  {'Sent':<26} {count:>12} {count:>12}")
        print(f"  {'Received/ACKd':<26} {be_recv:>12} {rel_acked:>12}")
        print(f"  {'Loss rate':<26} {bl:>11.1f}% {rl:>11.1f}%")
        if be_rtts:
            print(f"  {'Avg RTT (ms)':<26} {statistics.mean(be_rtts):>12.2f}"
                  f" {statistics.mean(rel_rtts) if rel_rtts else 0:>12.2f}")
            jb = statistics.stdev(be_rtts) if len(be_rtts) > 1 else 0
            jr = statistics.stdev(rel_rtts) if len(rel_rtts) > 1 else 0
            print(f"  {'Jitter σ (ms)':<26} {jb:>12.2f} {jr:>12.2f}")
        print(f"{'─'*54}")
        print(f"  Reliable: {'\033[92m✔ 0% loss\033[0m' if rl==0 else f'⚠ {rl:.1f}% residual'}\n")

    def run_cli(self):
        print(f"\n  Commands: send [group] <msg> | perf [n] | leave <g> | "
              f"msgs | events [n] | stats | verbose | quit\n")
        while True:
            try:
                line = input(f"{self.name}> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not line: continue
            parts = line.split(None, 2)
            cmd   = parts[0].lower()

            if cmd == 'quit':
                break
            elif cmd == 'send':
                if len(parts) == 2: self.send(parts[1])
                elif len(parts) >= 3:
                    try: self.send(parts[2], group_id=int(parts[1]))
                    except ValueError: self.send(parts[1]+' '+parts[2])
            elif cmd == 'perf':
                count = int(parts[1]) if len(parts) > 1 else 40
                threading.Thread(target=self.run_performance_comparison,
                                 args=(count,), daemon=True).start()
            elif cmd == 'leave':
                if len(parts) >= 2: self.leave(int(parts[1]))
            elif cmd == 'msgs':
                with self._msg_lock:
                    recent = list(self._messages)[-10:]
                if not recent: print("  (no messages)")
                for m in recent:
                    t = time.strftime('%H:%M:%S', time.localtime(m['at']))
                    print(f"  [{t}] {m['sender']:10s}: {m['msg']}")
            elif cmd == 'events':
                n = int(parts[1]) if len(parts) > 1 else 15
                for ev in self.transport.get_events(n):
                    print(f"  {ev}")
            elif cmd == 'stats':
                print(f"  transport: {self.transport.get_stats()}")
                print(f"  messages: {len(self._messages)}")
                print(f"  server_alive: {self._server_alive}")
            elif cmd == 'verbose':
                self.verbose = not self.verbose
                logging.getLogger().setLevel(
                    logging.DEBUG if self.verbose else logging.WARNING)
                print(f"  verbose = {self.verbose}")
            else:
                print("  Unknown command.")

        self.transport.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='RGNS Client v2')
    parser.add_argument('name')
    parser.add_argument('--server',  default='127.0.0.1')
    parser.add_argument('--port',    type=int, default=DEFAULT_PORT)
    parser.add_argument('--lport',   type=int, default=0)
    parser.add_argument('--groups',  default='1')
    parser.add_argument('--loss',    type=float, default=0.0)
    parser.add_argument('--dtls',    action='store_true')
    parser.add_argument('--psk',     default='rgns-default-psk')
    parser.add_argument('--verbose', action='store_true')
    args = parser.parse_args()

    groups = [int(g) for g in args.groups.split(',')]
    client = NotificationClient(
        name=args.name, server_addr=(args.server, args.port),
        local_port=args.lport, groups=groups,
        simulate_loss_pct=args.loss, use_dtls=args.dtls,
        dtls_psk=args.psk.encode(), verbose=args.verbose,
    )
    client.run_cli()
