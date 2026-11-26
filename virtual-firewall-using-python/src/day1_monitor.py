#!/usr/bin/env python3
"""
Personal Firewall - Day 1 (Monitoring Only)
-------------------------------------------
- Sniffs packets with Scapy
- Logs incoming/outgoing packets
- Basic IP/Port/Protocol rule matching (non-enforcing)
"""

from scapy.all import sniff, IP, TCP, UDP
import json
import logging
import socket

# -------------------------
# Direction Detection
# -------------------------
def get_local_ips():
    local_ips = []
    hostname = socket.gethostname()
    try:
        local_ips.append(socket.gethostbyname(hostname))
    except socket.gaierror:
        pass
    local_ips.extend(["127.0.0.1", "0.0.0.0"])
    return local_ips

LOCAL_IPS = get_local_ips()

def get_direction(packet):
    if IP in packet:
        src, dst = packet[IP].src, packet[IP].dst
        if src in LOCAL_IPS:
            return "outgoing"
        elif dst in LOCAL_IPS:
            return "incoming"
    return "unknown"

# -------------------------
# Rule Matching
# -------------------------
def load_rules(path="rules.json"):
    with open(path) as f:
        return json.load(f)

def match_rules(packet, rules):
    try:
        if IP in packet and packet[IP].src in rules.get("block_ips", []):
            return False
        if TCP in packet and int(packet[TCP].sport) in rules.get("block_ports", []):
            return False
        if UDP in packet and int(packet[UDP].sport) in rules.get("block_ports", []):
            return False
    except Exception as e:
        logging.error(f"Rule matching error: {e}")
    return True

# -------------------------
# Packet Callback
# -------------------------
def packet_callback(packet):
    direction = get_direction(packet)
    action = "ALLOWED" if match_rules(packet, rules) else "BLOCKED"
    msg = f"[{action}] {direction} {packet.summary()}"
    print(msg)
    logging.info(msg)

# -------------------------
# Main
# -------------------------
if __name__ == "__main__":
    logging.basicConfig(
        filename="firewall_day1.log",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s: %(message)s"
    )

    print("🚀 Personal Firewall Day 1 (Monitoring) started. Press Ctrl+C to stop.")
    rules = load_rules()
    sniff(prn=packet_callback, store=False)
