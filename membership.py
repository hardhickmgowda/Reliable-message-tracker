"""
membership.py - Group Membership Management
=============================================
Tracks:
  • Which subscribers belong to which group
  • Subscriber heartbeat / liveness
  • Subscription timestamps
"""

import time
import threading
import logging
from dataclasses import dataclass, field
from typing import Dict, Set, Optional, List, Tuple

log = logging.getLogger('membership')

HEARTBEAT_TIMEOUT = 15.0   # seconds without heartbeat → subscriber considered dead


@dataclass
class Subscriber:
    name:       str
    addr:       Tuple[str, int]
    sender_id:  bytes
    groups:     Set[int]       = field(default_factory=set)
    joined_at:  float          = field(default_factory=time.time)
    last_seen:  float          = field(default_factory=time.time)
    ack_count:  int            = 0
    miss_count: int            = 0

    @property
    def key(self) -> str:
        return f"{self.addr[0]}:{self.addr[1]}"

    def touch(self):
        self.last_seen = time.time()

    def is_alive(self) -> bool:
        return (time.time() - self.last_seen) < HEARTBEAT_TIMEOUT

    def to_dict(self) -> dict:
        return {
            'name':      self.name,
            'addr':      list(self.addr),
            'groups':    list(self.groups),
            'joined_at': self.joined_at,
            'last_seen': self.last_seen,
            'ack_count': self.ack_count,
            'miss_count':self.miss_count,
            'alive':     self.is_alive(),
        }


class MembershipManager:
    """Thread-safe membership registry."""

    def __init__(self):
        self._lock        = threading.RLock()
        # addr_key → Subscriber
        self._subscribers: Dict[str, Subscriber] = {}
        # group_id → set of addr_keys
        self._groups:      Dict[int, Set[str]]   = {}

        self._reap_thread = threading.Thread(target=self._reap_loop, daemon=True)
        self._reap_thread.start()

    # ── Join / Leave ─────────────────────────────────────────────────
    def join(self, name: str, addr: Tuple[str, int],
             sender_id: bytes, group_id: int) -> Subscriber:
        key = f"{addr[0]}:{addr[1]}"
        with self._lock:
            sub = self._subscribers.get(key)
            if sub is None:
                sub = Subscriber(name=name, addr=addr, sender_id=sender_id)
                self._subscribers[key] = sub
                log.info("New subscriber: %s @ %s", name, addr)
            sub.touch()
            sub.groups.add(group_id)
            if group_id not in self._groups:
                self._groups[group_id] = set()
            self._groups[group_id].add(key)
            log.info("%s joined group %d (total in group: %d)",
                     name, group_id, len(self._groups[group_id]))
        return sub

    def leave(self, addr: Tuple[str, int], group_id: int):
        key = f"{addr[0]}:{addr[1]}"
        with self._lock:
            sub = self._subscribers.get(key)
            if sub:
                sub.groups.discard(group_id)
                log.info("%s left group %d", sub.name, group_id)
            if group_id in self._groups:
                self._groups[group_id].discard(key)
                if not self._groups[group_id]:
                    del self._groups[group_id]

    def touch(self, addr: Tuple[str, int]):
        key = f"{addr[0]}:{addr[1]}"
        with self._lock:
            sub = self._subscribers.get(key)
            if sub:
                sub.touch()

    # ── Query ────────────────────────────────────────────────────────
    def get_group_members(self, group_id: int) -> List[Subscriber]:
        with self._lock:
            keys = self._groups.get(group_id, set())
            return [self._subscribers[k] for k in keys
                    if k in self._subscribers and self._subscribers[k].is_alive()]

    def get_subscriber(self, addr: Tuple[str, int]) -> Optional[Subscriber]:
        key = f"{addr[0]}:{addr[1]}"
        with self._lock:
            return self._subscribers.get(key)

    def all_subscribers(self) -> List[Subscriber]:
        with self._lock:
            return list(self._subscribers.values())

    def group_ids(self) -> List[int]:
        with self._lock:
            return list(self._groups.keys())

    def roster(self) -> dict:
        """Return a serialisable roster dict."""
        with self._lock:
            return {
                'groups': {
                    gid: [self._subscribers[k].to_dict()
                          for k in members if k in self._subscribers]
                    for gid, members in self._groups.items()
                },
                'total': len(self._subscribers),
            }

    # ── Liveness Reaper ──────────────────────────────────────────────
    def _reap_loop(self):
        while True:
            time.sleep(5)
            dead = []
            with self._lock:
                for key, sub in list(self._subscribers.items()):
                    if not sub.is_alive():
                        dead.append((key, sub))
            for key, sub in dead:
                log.warning("Subscriber %s @ %s timed out – removing", sub.name, sub.addr)
                with self._lock:
                    self._subscribers.pop(key, None)
                    for grp_members in self._groups.values():
                        grp_members.discard(key)
