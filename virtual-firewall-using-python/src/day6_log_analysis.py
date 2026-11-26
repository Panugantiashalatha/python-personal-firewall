#!/usr/bin/env python3
"""
Day 6 – Firewall Log Analysis & Summary
Analyzes firewall.log, counts allowed/blocked packets, shows per IP stats,
and optionally generates a bar chart of blocked packets per IP.
"""

import os
from collections import Counter
import matplotlib.pyplot as plt

LOG_FILE = "firewall.log"

if not os.path.exists(LOG_FILE):
    print(f"Log file '{LOG_FILE}' not found. Run the firewall first.")
    exit(1)

allowed_count = 0
blocked_count = 0
blocked_ips = []

with open(LOG_FILE, "r") as f:
    for line in f:
        line = line.strip()
        if "[ALLOWED]" in line:
            allowed_count += 1
        elif "[BLOCKED]" in line:
            blocked_count += 1
            for part in line.split():
                if part.count('.') == 3:
                    blocked_ips.append(part)

print("===== Firewall Log Analysis =====")
print(f"Total allowed packets: {allowed_count}")
print(f"Total blocked packets: {blocked_count}")

if blocked_ips:
    counter = Counter(blocked_ips)
    print("\nBlocked packets per IP:")
    for ip, count in counter.items():
        print(f"{ip}: {count}")
else:
    print("\nNo blocked packets detected.")

# Optional bar chart visualization
if blocked_ips:
    counter = Counter(blocked_ips)
    plt.figure(figsize=(8,5))
    plt.bar(counter.keys(), counter.values(), color='red')
    plt.xticks(rotation=45)
    plt.ylabel("Blocked Packets")
    plt.title("Blocked Packets per IP")
    plt.tight_layout()
    plt.show()
