"""
wifi_demo.py - Same-WiFi Multi-Machine Demo Helper
====================================================
Run this on the SERVER machine first, then run clients on other machines.

SERVER machine:
  python wifi_demo.py server

CLIENT machine (replace IP with server's LAN IP):
  python wifi_demo.py client Alice --server 192.168.1.X --groups 1,2

Or use the automated demo from any machine:
  python demo/demo.py --server 192.168.1.X --users 4 --loss 20

This file also shows how to discover the server's LAN IP automatically.
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import socket
import argparse


def get_local_ip() -> str:
    """Find the machine's LAN IP (not loopback)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        return s.getsockname()[0]
    except Exception:
        return '127.0.0.1'
    finally:
        s.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='WiFi Multi-Machine Demo Helper')
    sub = parser.add_subparsers(dest='mode')

    sp = sub.add_parser('server', help='Run the notification server')
    sp.add_argument('--port', type=int, default=5555)
    sp.add_argument('--loss', type=float, default=0.0)

    cp = sub.add_parser('client', help='Run a subscriber client')
    cp.add_argument('name', help='Your name')
    cp.add_argument('--server', required=True, help="Server's LAN IP")
    cp.add_argument('--port',   type=int, default=5555)
    cp.add_argument('--lport',  type=int, default=0)
    cp.add_argument('--groups', default='1')
    cp.add_argument('--loss',   type=float, default=0.0)

    args = parser.parse_args()

    if args.mode == 'server':
        from server.server import NotificationServer
        lan_ip = get_local_ip()
        print(f"\n  LAN IP : {lan_ip}")
        print(f"  Port   : {args.port}")
        print(f"  → Tell clients to use --server {lan_ip}\n")
        srv = NotificationServer(host='0.0.0.0', port=args.port,
                                 simulate_loss_pct=args.loss)
        srv.run_cli()

    elif args.mode == 'client':
        from client.client import NotificationClient
        groups = [int(g) for g in args.groups.split(',')]
        client = NotificationClient(
            name        = args.name,
            server_addr = (args.server, args.port),
            local_port  = args.lport,
            groups      = groups,
            simulate_loss_pct = args.loss,
        )
        client.run_cli()

    else:
        parser.print_help()
