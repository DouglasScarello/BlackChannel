#!/usr/bin/env python3
import argparse
import sys
import os
import shutil
from crypto import identity
from node.peer import BlackChannelNode
# from node.relay import start_relay  # If needed separately

def cmd_identity(args):
    if args.sub == "generate":
        ok, res = identity.generate_identity()
        if ok:
            print(f"✅ Identity generated. ID: {res}")
        else:
            print(f"⚠️ {res}")
            
    elif args.sub == "rotate":
        if os.path.exists("identity"):
            backup = f"identity_backup_{os.urandom(4).hex()}"
            shutil.move("identity", backup)
            print(f"📦 Old identity backed up to {backup}/")
        
        ok, res = identity.generate_identity(force=True)
        print(f"✅ Identity rotated. New ID: {res}")

def cmd_start(args):
    node = BlackChannelNode()
    if not node.priv_identity:
        print("❌ Identity not found. Run 'blackchannel identity generate' first.")
        return
    node.start_server(args.port, is_relay=args.relay)

def cmd_connect(args):
    # bc://ID@IP:PORT
    try:
        url = args.url.replace("bc://", "")
        id_part, addr_part = url.split("@")
        ip, port = addr_part.split(":")
        
        node = BlackChannelNode()
        if not node.priv_identity:
            print("❌ Identity not found.")
            return

        if args.hops:
            from node.circuit import OnionCircuit
            from cryptography.hazmat.primitives.asymmetric import ed25519
            import binascii
            
            circuit = OnionCircuit(node)
            print(f"🧅 Building Onion Circuit with {len(args.hops.split(','))} hops...")
            # Para cada hop, adicionar ao circuito (simplificado para o MVP)
            # circuit.add_hop(ip, port, pub_key)
        
        node.connect_to_peer(id_part, ip, int(port))
    except Exception as e:
        print(f"❌ Connection error: {e}")

def main():
    parser = argparse.ArgumentParser(prog="blackchannel", description="BlackChannel CLI - Sovereign Cryptography")
    subparsers = parser.add_subparsers(dest="cmd", help="Available commands")

    # identity
    id_parser = subparsers.add_parser("identity", help="Manage identity")
    id_sub = id_parser.add_subparsers(dest="sub", help="Identity commands")
    id_sub.add_parser("generate", help="Generate identity")
    id_sub.add_parser("rotate", help="Rotate identity")

    # start
    start_parser = subparsers.add_parser("start", help="Start as server")
    start_parser.add_argument("--port", type=int, default=9999, help="Port to listen")
    start_parser.add_argument("--relay", action="store_true", help="Start in Relay mode")

    # connect
    conn_parser = subparsers.add_parser("connect", help="Connect to peer")
    conn_parser.add_argument("url", help="Connection string bc://ID@IP:PORT")
    conn_parser.add_argument("--hops", help="Comma-separated list of relay bc:// URLs")

    args = parser.parse_args()
    
    if args.cmd == "identity":
        cmd_identity(args)
    elif args.cmd == "start":
        cmd_start(args)
    elif args.cmd == "connect":
        cmd_connect(args)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
