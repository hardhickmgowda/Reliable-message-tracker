# Reliable Group Notification System (RGNS)

A custom **UDP-based reliable group notification system** built from scratch in Python.

## Features

| Feature | Description |
|---|---|
| Custom packet format | Magic bytes, version, type, flags, seq/ack numbers, 32-bit checksum |
| Reliable delivery | ARQ retransmission with exponential back-off & jitter |
| RTT estimation | Jacobson/Karels algorithm (same as TCP) |
| Group membership | Dynamic join/leave, liveness heartbeats, automatic reaping |
| Loss detection | Sequence tracking, duplicate filtering, NACK support |
| Performance comparison | Side-by-side: Reliable UDP vs Best-effort UDP |
| Multi-user | N clients on same WiFi or loopback |
| Simulated loss | Inject packet loss on server or client for testing |

## Project Structure

```
reliable_group_notify/
├── common/
│   ├── packet.py       # Packet format, encode/decode, checksum
│   ├── transport.py    # Reliable UDP (ARQ, RTT, retransmit)
│   └── membership.py   # Group membership management
├── server/
│   └── server.py       # Notification server
├── client/
│   └── client.py       # Subscriber client
├── demo/
│   └── demo.py         # Automated multi-user demo (all in one process)
├── wifi_demo.py        # Multi-machine WiFi helper
└── README.md
```

## Packet Format

```
Bytes  0-3  : MAGIC = b'RGNS'
Byte   4    : VERSION = 1
Byte   5    : TYPE  (DATA/ACK/NACK/JOIN/LEAVE/HEARTBEAT/ROSTER/PERF_PROBE...)
Byte   6    : FLAGS (RELIABLE | FRAGMENTED | LAST_FRAG | ENCRYPTED | COMPRESSED)
Byte   7    : RESERVED
Bytes  8-11 : SEQ_NUM (32-bit, wraps with comparison)
Bytes 12-15 : ACK_NUM (32-bit, echoed in ACK packets)
Bytes 16-17 : GROUP_ID (16-bit)
Bytes 18-19 : PAYLOAD_LEN (16-bit)
Bytes 20-35 : SENDER_ID (16 bytes, MD5 of name)
Bytes 32-35 : CHECKSUM (SHA-256 truncated to 32 bits)
Bytes 36+   : PAYLOAD (up to 1400 bytes, JSON or binary)
```

---

## Quick Start

### Option A – Automated Local Demo (Recommended)

Runs server + 4 clients in one process, goes through 5 scenarios:

```bash
# Default: 4 users, 2 groups, no loss
python demo/demo.py

# With 25% packet loss to see retransmission
python demo/demo.py --users 5 --loss 25 --probes 60

# Larger test
python demo/demo.py --users 8 --groups 3 --loss 15 --probes 100
```

---

### Option B – Manual (separate terminals)

**Terminal 1 – Server:**
```bash
python server/server.py
# With 20% simulated loss:
python server/server.py --loss 20
```

Server CLI commands:
```
send <group_id> <message>   # Broadcast a notification
roster                      # Show current subscribers
stats                       # Transport statistics
loss <pct>                  # Change simulated loss live
quit
```

**Terminal 2+ – Clients (one per terminal):**
```bash
python client/client.py Alice --groups 1,2
python client/client.py Bob   --groups 1
python client/client.py Carol --groups 2
```

Client CLI commands:
```
send <message>              # Send to default group
send <group_id> <message>   # Send to specific group
perf [count]                # Run performance comparison
leave <group_id>            # Leave a group
stats                       # Transport statistics
quit
```

---

### Option C – Same WiFi, Multiple Machines

**Server machine (run first):**
```bash
python wifi_demo.py server
# Will print: LAN IP: 192.168.1.X
```

**Each client machine:**
```bash
python wifi_demo.py client Alice --server 192.168.1.X --groups 1
python wifi_demo.py client Bob   --server 192.168.1.X --groups 1,2
```

**Automated demo from a client machine (server running separately):**
```bash
python demo/demo.py --server 192.168.1.X --users 4 --loss 20
```

---

## Reliability Mechanism

1. **Sender** sets `RELIABLE` flag, stores packet in pending table
2. **Receiver** sends `ACK` with `ack_num = original seq_num`
3. **Sender** removes from pending on ACK, updates RTT estimate
4. **Retry thread** checks every 50 ms for expired RTO deadlines
5. **Retransmit** with exponential back-off: `rto = min(rto * 2 * jitter, 16s)`
6. After `MAX_RETRIES=8` failures → packet declared lost, callback fired

---

## Performance Comparison

The demo sends N probes in two modes:

| Mode | Mechanism | Expected result |
|---|---|---|
| Best-effort UDP | Raw `sendto`, no ACK | Fast but lossy under interference |
| Reliable UDP (ours) | ARQ + retransmit | 0% loss, higher avg RTT |

Metrics reported: delivery rate, average RTT, jitter (σ).

---

## Requirements

- Python 3.8+
- No external libraries required (pure stdlib)
