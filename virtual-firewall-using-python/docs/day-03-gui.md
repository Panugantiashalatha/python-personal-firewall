# Day 3: GUI, live monitoring and dynamic rules

**Stack:** Tkinter, matplotlib, Scapy, iptables

## Goal
Add a desktop interface to start and stop monitoring, edit rules and watch traffic live.

## What the GUI does
- Start and stop monitoring buttons, apply rules from JSON, and flush rules added by the script.
- Add and remove blocked IPs and ports, plus a "Block ICMP (ping)" checkbox.
- Live log pane and a live Allowed vs Blocked packets-per-second chart.
- Rules are written back to `rules.json`.

## Evidence
![Day 3 GUI: blocked IP 192.168.1.7, blocked port 80, live log and traffic chart](../screenshots/day3-gui-live-log-and-chart.png)
*Day 3 GUI: blocked IP 192.168.1.7, blocked port 80, live log and traffic chart*

![Verification: ping to 192.168.1.7 gets 100% packet loss, curl fails on port 80, and the iptables ICMP DROP rule on OUTPUT has counted 4 packets](../screenshots/day3-verification-ping-curl-iptables.png)
*Verification: ping to 192.168.1.7 gets 100% packet loss, curl fails on port 80, and the iptables ICMP DROP rule on OUTPUT has counted 4 packets*

![tail -f firewall.log showing timestamped ALLOWED entries](../screenshots/day3-firewall-log-tail.png)
*tail -f firewall.log showing timestamped ALLOWED entries*

## Note
The GUI source file is not included in this repository, only the screenshots above. The notes I kept for Day 3 show the backend (iptables helpers, sniffer thread, counters) but omit the `FirewallGUI` class body.

---
[Back to project README](../README.md)
