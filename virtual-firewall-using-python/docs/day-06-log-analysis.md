# Day 6: Log analysis

**Script:** [`src/day6_log_analysis.py`](../src/day6_log_analysis.py)

## Goal
Summarise `firewall.log`: total allowed and blocked packets, blocked packets per IP, and a chart.

## Result
```
===== Firewall Log Analysis =====
Total allowed packets: 7940
Total blocked packets: 48

Blocked packets per IP:
192.168.1.7: 48
8.8.8.8: 48
```

![Bar chart: blocked packets per IP](../screenshots/day6-blocked-packets-per-ip-chart.png)
*Bar chart: blocked packets per IP*

## How to read this
- The 48 blocked packets are ICMP echo requests and replies between `192.168.1.7` and `8.8.8.8`. Each log line contains both addresses, so the script counts each IP once per line and the two totals match.
- These are packets the Day 5 monitor **labelled** blocked from the rules. They show the rules matched the traffic, not that the kernel dropped it (see the Day 5 limitation).
- The script finds IPs by looking for tokens with three dots. A proper parser with a regex or structured log format would be more robust.

---
[Back to project README](../README.md)
