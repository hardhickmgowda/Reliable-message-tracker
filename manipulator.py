"""
manipulator.py - Live Packet Manipulation Engine
=================================================
Intercepts packets in the transport layer and can apply:
  • DROP       – probabilistic or targeted packet loss
  • CORRUPT    – flip bits in payload / header
  • DELAY      – hold packet for N ms before forwarding
  • DUPLICATE  – send the packet twice
  • REORDER    – shuffle packet arrival order
  • TAMPER     – modify payload content
  • REPLAY     – resend old packets to test replay protection

Each rule is keyed by a name and applies to a flow (src, dst, direction).
Rules can be enabled/disabled live from the CLI.

This plugs into the transport as a middleware hook:
  transport._manipulator = PacketManipulator(...)
"""

import threading
import time
import random
import logging
import struct
import copy
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple, Dict
from enum import IntEnum

log = logging.getLogger('manipulator')


# ── Rule Types ────────────────────────────────────────────────────────
class ManipType(IntEnum):
    DROP      = 1
    CORRUPT   = 2
    DELAY     = 3
    DUPLICATE = 4
    REORDER   = 5
    TAMPER    = 6
    REPLAY    = 7


@dataclass
class ManipRule:
    name:       str
    mtype:      ManipType
    prob:       float = 1.0        # 0.0–1.0 probability of applying
    param:      float = 0.0        # ms for DELAY, bits flipped for CORRUPT, etc.
    enabled:    bool  = True
    # Flow filter (None = match all)
    src_filter: Optional[str] = None   # "ip:port" or None
    dst_filter: Optional[str] = None
    # Internal counters
    applied:    int = field(default=0, repr=False)
    seen:       int = field(default=0, repr=False)

    def matches(self, src: Tuple, dst: Tuple) -> bool:
        sk = f"{src[0]}:{src[1]}"
        dk = f"{dst[0]}:{dst[1]}"
        if self.src_filter and self.src_filter != sk:
            return False
        if self.dst_filter and self.dst_filter != dk:
            return False
        return True


# ── Delayed packet ────────────────────────────────────────────────────
@dataclass
class _Delayed:
    data:    bytes
    src:     Tuple
    dst:     Tuple
    deliver: Callable          # fn(data, src, dst)
    at:      float             # monotonic delivery time


# ══════════════════════════════════════════════════════════════════════
# PacketManipulator
# ══════════════════════════════════════════════════════════════════════
class PacketManipulator:
    """
    Middleware that sits between the socket and the application layer.
    Call .process(data, src, dst, deliver_fn) for every outgoing/incoming packet.
    deliver_fn(data, dst) actually sends the packet.
    """

    def __init__(self):
        self._rules:    Dict[str, ManipRule] = {}
        self._lock      = threading.Lock()
        self._delay_q:  List[_Delayed]       = []
        self._replay_q: List[bytes]          = []   # saved packets for replay

        # Stats
        self.stats = {
            'total_seen':      0,
            'total_dropped':   0,
            'total_corrupted': 0,
            'total_delayed':   0,
            'total_duped':     0,
            'total_replayed':  0,
            'total_tampered':  0,
        }
        self._stats_lock = threading.Lock()

        # Delay dispatcher thread
        self._running = True
        self._delay_thread = threading.Thread(target=self._delay_loop, daemon=True)
        self._delay_thread.start()

    # ── Public API ───────────────────────────────────────────────────
    def add_rule(self, rule: ManipRule):
        with self._lock:
            self._rules[rule.name] = rule
        log.info("Manipulator: rule added [%s] type=%s prob=%.0f%%",
                 rule.name, rule.mtype.name, rule.prob * 100)

    def remove_rule(self, name: str):
        with self._lock:
            self._rules.pop(name, None)
        log.info("Manipulator: rule removed [%s]", name)

    def enable(self, name: str, enabled: bool = True):
        with self._lock:
            if name in self._rules:
                self._rules[name].enabled = enabled
        log.info("Manipulator: rule [%s] %s",
                 name, 'ENABLED' if enabled else 'DISABLED')

    def clear(self):
        with self._lock:
            self._rules.clear()
        log.info("Manipulator: all rules cleared")

    def get_rules(self) -> List[ManipRule]:
        with self._lock:
            return list(self._rules.values())

    def get_stats(self) -> dict:
        with self._stats_lock:
            return dict(self.stats)

    # ── Core Process ─────────────────────────────────────────────────
    def process(self, data: bytes, src: Tuple, dst: Tuple,
                deliver: Callable[[bytes, Tuple], None]) -> bool:
        """
        Inspect `data` travelling from src→dst.
        Call deliver(data, dst) to actually forward it (possibly modified).
        Returns True if packet was delivered, False if dropped.
        """
        with self._stats_lock:
            self.stats['total_seen'] += 1

        with self._lock:
            active_rules = [r for r in self._rules.values()
                            if r.enabled and r.matches(src, dst)]

        delivered = True
        current_data = bytearray(data)

        for rule in active_rules:
            rule.seen += 1
            if random.random() > rule.prob:
                continue

            if rule.mtype == ManipType.DROP:
                rule.applied += 1
                with self._stats_lock:
                    self.stats['total_dropped'] += 1
                log.info("🗑  [DROP] %s→%s seq=%s rule='%s'",
                         _fmt(src), _fmt(dst), _peek_seq(data), rule.name)
                return False   # drop immediately

            elif rule.mtype == ManipType.CORRUPT:
                n_bits = max(1, int(rule.param))
                current_data = _corrupt_bits(bytes(current_data), n_bits)
                rule.applied += 1
                with self._stats_lock:
                    self.stats['total_corrupted'] += 1
                log.info("💀 [CORRUPT] %s→%s seq=%s (%d bits) rule='%s'",
                         _fmt(src), _fmt(dst), _peek_seq(data), n_bits, rule.name)

            elif rule.mtype == ManipType.DELAY:
                delay_ms = rule.param + random.uniform(-rule.param * 0.1, rule.param * 0.1)
                at = time.monotonic() + delay_ms / 1000
                self._delay_q.append(
                    _Delayed(bytes(current_data), src, dst, deliver, at)
                )
                rule.applied += 1
                with self._stats_lock:
                    self.stats['total_delayed'] += 1
                log.info("⏱  [DELAY] %s→%s seq=%s %.0f ms rule='%s'",
                         _fmt(src), _fmt(dst), _peek_seq(data), delay_ms, rule.name)
                return True    # will be delivered later

            elif rule.mtype == ManipType.DUPLICATE:
                rule.applied += 1
                with self._stats_lock:
                    self.stats['total_duped'] += 1
                log.info("👯 [DUP] %s→%s seq=%s rule='%s'",
                         _fmt(src), _fmt(dst), _peek_seq(data), rule.name)
                deliver(bytes(current_data), dst)   # first copy now
                time.sleep(0.005)
                deliver(bytes(current_data), dst)   # second copy
                return True

            elif rule.mtype == ManipType.REORDER:
                # Buffer current, deliver a random previously buffered packet
                rule.applied += 1
                if self._replay_q:
                    old = self._replay_q.pop(random.randrange(len(self._replay_q)))
                    deliver(old, dst)
                    self._replay_q.append(bytes(current_data))
                    log.info("🔀 [REORDER] delivered older pkt, buffered seq=%s rule='%s'",
                             _peek_seq(data), rule.name)
                else:
                    self._replay_q.append(bytes(current_data))
                    log.info("🔀 [REORDER] buffered seq=%s (no older pkt yet) rule='%s'",
                             _peek_seq(data), rule.name)
                return True

            elif rule.mtype == ManipType.TAMPER:
                current_data = _tamper_payload(bytes(current_data))
                rule.applied += 1
                with self._stats_lock:
                    self.stats['total_tampered'] += 1
                log.info("✏️  [TAMPER] %s→%s seq=%s rule='%s'",
                         _fmt(src), _fmt(dst), _peek_seq(data), rule.name)

            elif rule.mtype == ManipType.REPLAY:
                if self._replay_q:
                    old = self._replay_q[0]
                    rule.applied += 1
                    with self._stats_lock:
                        self.stats['total_replayed'] += 1
                    log.info("♻️  [REPLAY] resending old pkt to %s rule='%s'",
                             _fmt(dst), rule.name)
                    deliver(old, dst)
                self._replay_q.append(bytes(current_data))
                if len(self._replay_q) > 20:
                    self._replay_q.pop(0)

        deliver(bytes(current_data), dst)
        return True

    # ── Delay delivery loop ──────────────────────────────────────────
    def _delay_loop(self):
        while self._running:
            time.sleep(0.005)
            now = time.monotonic()
            ready = [d for d in self._delay_q if d.at <= now]
            for d in ready:
                self._delay_q.remove(d)
                try:
                    d.deliver(d.data, d.dst)
                except Exception as e:
                    log.error("Delayed delivery error: %s", e)

    def stop(self):
        self._running = False

    # ── Preset rules ─────────────────────────────────────────────────
    @staticmethod
    def preset_lossy(pct: float) -> ManipRule:
        return ManipRule('lossy', ManipType.DROP, prob=pct / 100)

    @staticmethod
    def preset_slow(delay_ms: float) -> ManipRule:
        return ManipRule('slow', ManipType.DELAY, prob=1.0, param=delay_ms)

    @staticmethod
    def preset_corrupt(pct: float, bits: int = 2) -> ManipRule:
        return ManipRule('corrupt', ManipType.CORRUPT, prob=pct / 100, param=bits)

    @staticmethod
    def preset_duplicate(pct: float) -> ManipRule:
        return ManipRule('duplicate', ManipType.DUPLICATE, prob=pct / 100)


# ── Helpers ───────────────────────────────────────────────────────────
def _fmt(addr: Tuple) -> str:
    return f"{addr[0]}:{addr[1]}"


def _peek_seq(data: bytes) -> str:
    """Try to read seq_num from RGNS packet header (bytes 8-11)."""
    if len(data) >= 12 and data[:4] == b'RGNS':
        seq = struct.unpack('!I', data[8:12])[0]
        return str(seq)
    return '?'


def _corrupt_bits(data: bytes, n_bits: int) -> bytes:
    """Flip n_bits random bits in the packet (avoid first 4 magic bytes)."""
    if len(data) <= 4:
        return data
    arr = bytearray(data)
    for _ in range(n_bits):
        byte_idx = random.randint(4, len(arr) - 1)
        bit_idx  = random.randint(0, 7)
        arr[byte_idx] ^= (1 << bit_idx)
    return bytes(arr)


def _tamper_payload(data: bytes) -> bytes:
    """Overwrite a few payload bytes with garbage."""
    # RGNS header is 36 bytes; tamper after that
    hdr_size = 36
    if len(data) <= hdr_size:
        return data
    arr = bytearray(data)
    start = hdr_size
    end   = min(start + 8, len(arr))
    for i in range(start, end):
        arr[i] = random.randint(0, 255)
    return bytes(arr)


# ══════════════════════════════════════════════════════════════════════
# ManipulatorCLI  – interactive rule manager
# ══════════════════════════════════════════════════════════════════════
class ManipulatorCLI:
    """
    Standalone interactive CLI to control a PacketManipulator.
    Can be embedded in server or run in a separate thread.
    """

    HELP = """
Packet Manipulator Commands:
  add drop   <name> <prob%>               Drop packets with probability
  add corrupt <name> <prob%> [bits=2]     Corrupt N bits with probability
  add delay   <name> <ms>                 Delay all packets by ms
  add dup     <name> <prob%>              Duplicate packets
  add reorder <name>                      Reorder packets randomly
  add tamper  <name> <prob%>              Tamper payload bytes
  add replay  <name>                      Replay old packets

  rm  <name>                              Remove a rule
  on  <name>                              Enable a rule
  off <name>                              Disable a rule
  list                                    Show all rules + counters
  stats                                   Show manipulation statistics
  clear                                   Remove all rules
  help                                    This help
"""

    def __init__(self, manip: PacketManipulator):
        self.manip = manip

    def run(self, prompt: str = 'manip> '):
        print(self.HELP)
        while True:
            try:
                line = input(prompt).strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not line:
                continue
            self._handle(line)

    def _handle(self, line: str):
        parts = line.split()
        cmd = parts[0].lower()

        if cmd == 'add' and len(parts) >= 3:
            sub = parts[1].lower()
            name = parts[2]
            try:
                if sub == 'drop':
                    prob = float(parts[3]) / 100 if len(parts) > 3 else 0.5
                    self.manip.add_rule(ManipRule(name, ManipType.DROP, prob=prob))
                elif sub == 'corrupt':
                    prob = float(parts[3]) / 100 if len(parts) > 3 else 0.3
                    bits = int(parts[4]) if len(parts) > 4 else 2
                    self.manip.add_rule(ManipRule(name, ManipType.CORRUPT, prob=prob, param=bits))
                elif sub == 'delay':
                    ms = float(parts[3]) if len(parts) > 3 else 200
                    self.manip.add_rule(ManipRule(name, ManipType.DELAY, prob=1.0, param=ms))
                elif sub == 'dup':
                    prob = float(parts[3]) / 100 if len(parts) > 3 else 0.3
                    self.manip.add_rule(ManipRule(name, ManipType.DUPLICATE, prob=prob))
                elif sub == 'reorder':
                    self.manip.add_rule(ManipRule(name, ManipType.REORDER, prob=1.0))
                elif sub == 'tamper':
                    prob = float(parts[3]) / 100 if len(parts) > 3 else 0.2
                    self.manip.add_rule(ManipRule(name, ManipType.TAMPER, prob=prob))
                elif sub == 'replay':
                    self.manip.add_rule(ManipRule(name, ManipType.REPLAY, prob=1.0))
                else:
                    print(f"  Unknown type: {sub}")
            except (IndexError, ValueError) as e:
                print(f"  Error: {e}")

        elif cmd == 'rm' and len(parts) >= 2:
            self.manip.remove_rule(parts[1])
            print(f"  Rule '{parts[1]}' removed")

        elif cmd == 'on' and len(parts) >= 2:
            self.manip.enable(parts[1], True)

        elif cmd == 'off' and len(parts) >= 2:
            self.manip.enable(parts[1], False)

        elif cmd == 'clear':
            self.manip.clear()
            print("  All rules cleared")

        elif cmd == 'list':
            rules = self.manip.get_rules()
            if not rules:
                print("  (no rules)")
            for r in rules:
                status = '✓' if r.enabled else '✗'
                print(f"  [{status}] {r.name:15s}  {r.mtype.name:10s}  "
                      f"prob={r.prob*100:.0f}%  param={r.param}  "
                      f"seen={r.seen}  applied={r.applied}")

        elif cmd == 'stats':
            for k, v in self.manip.get_stats().items():
                print(f"  {k:<25} {v}")

        elif cmd == 'help':
            print(self.HELP)

        else:
            print("  Unknown command. Type 'help'.")
