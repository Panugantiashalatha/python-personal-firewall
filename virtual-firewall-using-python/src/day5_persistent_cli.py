#!/usr/bin/env python3
"""
Day 5 – Persistent & Interactive Personal Firewall (CLI)
---------------------------------------------------------
Features:
  - Dynamic rule management via command-line interface
  - Persistent rule storage in rules.json
  - Live packet monitoring using Scapy
  - Automatic ignore of broadcast/multicast noise
  - Clean shutdown and logging
"""

import os
import json
import ipaddress
import threading
from scapy.all import sniff, IP, TCP, UDP, ICMP

RULES_FILE = "rules.json"
LOG_FILE = "firewall.log"
RUNNING = True

# ------------------------- Rule Handling -------------------------

def load_rules():
    if not os.path.exists(RULES_FILE):
        default = {"block_ips": [], "block_ports": [], "block_protocols": []}
        with open(RULES_FILE, "w") as f:
            json.dump(default, f, indent=4)
        return default
    with open(RULES_FILE, "r") as f:
        return json.load(f)

def save_rules(rules):
    with open(RULES_FILE, "w") as f:
        json.dump(rules, f, indent=4)

# ------------------------- Packet Inspection -------------------------

def is_multicast_or_broadcast(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_multicast or ip_str == "255.255.255.255"
    except Exception:
        return False

def match_rules(pkt, rules):
    try:
        if IP not in pkt:
            return True
        src, dst = pkt[IP].src, pkt[IP].dst
        if is_multicast_or_broadcast(src) or is_multicast_or_broadcast(dst):
            return True
        if src in rules["block_ips"] or dst in rules["block_ips"]:
            return False
        if TCP in pkt or UDP in pkt:
            sport = pkt[TCP].sport if TCP in pkt else pkt[UDP].sport
            dport = pkt[TCP].dport if TCP in pkt else pkt[UDP].dport
            if sport in rules["block_ports"] or dport in rules["block_ports"]:
                return False
        proto = pkt[IP].proto
        proto_name = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, str(proto))
        if proto_name in rules["block_protocols"]:
            return False
        return True
    except Exception:
        return True

def log_packet(action, pkt):
    with open(LOG_FILE, "a") as f:
        f.write(f"[{action}] {pkt.summary()}\n")

def packet_callback(pkt):
    global RULES
    allowed = match_rules(pkt, RULES)
    action = "ALLOWED" if allowed else "BLOCKED"
    if not allowed:
        print(f"[{action}] {pkt.summary()}")
    log_packet(action, pkt)

# ------------------------- Sniffer -------------------------

def start_sniffer():
    print("Sniffer started... (Ctrl+C to stop monitoring)")
    filter_expr = "ip and not (udp dst port 1900 or udp dst port 15600)"
    sniff(filter=filter_expr, prn=packet_callback, store=False)

# ------------------------- CLI -------------------------

def command_loop():
    global RUNNING, RULES
    VALID_COMMANDS = ["list", "add", "remove", "monitor", "exit"]

    while RUNNING:
        try:
            cmd_line = input("firewall> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting CLI...")
            RUNNING = False
            break
        if not cmd_line:
            continue
        parts = cmd_line.split()
        cmd = parts[0].lower()
        if cmd == "exit":
            RUNNING = False
            print("Exiting firewall CLI...")
            break
        elif cmd == "list":
            print(json.dumps(RULES, indent=4))
        elif cmd == "monitor":
            start_sniffer()
        elif cmd == "add" and len(parts) == 3:
            target, value = parts[1], parts[2]
            if target == "ip" and value not in RULES["block_ips"]:
                RULES["block_ips"].append(value)
                save_rules(RULES)
                print(f"Added ip: {value}")
            elif target == "port":
                p = int(value)
                if p not in RULES["block_ports"]:
                    RULES["block_ports"].append(p)
                    save_rules(RULES)
                    print(f"Added port: {p}")
            elif target == "protocol":
                proto = value.upper()
                if proto not in RULES["block_protocols"]:
                    RULES["block_protocols"].append(proto)
                    save_rules(RULES)
                    print(f"Added protocol: {proto}")
        elif cmd == "remove" and len(parts) == 3:
            target, value = parts[1], parts[2]
            if target == "ip" and value in RULES["block_ips"]:
                RULES["block_ips"].remove(value)
                save_rules(RULES)
                print(f"Removed ip: {value}")
            elif target == "port":
                p = int(value)
                if p in RULES["block_ports"]:
                    RULES["block_ports"].remove(p)
                    save_rules(RULES)
                    print(f"Removed port: {p}")
            elif target == "protocol":
                proto = value.upper()
                if proto in RULES["block_protocols"]:
                    RULES["block_protocols"].remove(proto)
                    save_rules(RULES)
                    print(f"Removed protocol: {proto}")
        else:
            print("Commands:\n  list\n  add ip <addr>\n  add port <num>\n  add protocol <name>\n"
                  "  remove ip <addr>\n  remove port <num>\n  remove protocol <name>\n"
                  "  monitor\n  exit")

# ------------------------- Entry -------------------------

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("⚠️ Warning: Run this script with sudo for full functionality.")
    RULES = load_rules()
    print("=== Personal Firewall CLI Started ===")
    print("Type 'monitor' to begin sniffing packets.")
    print("Type 'list' to view rules, 'exit' to quit.\n")
    command_loop()
