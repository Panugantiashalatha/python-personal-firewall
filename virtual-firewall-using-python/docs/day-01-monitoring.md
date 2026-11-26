# Day 1: Monitoring firewall

**Script:** [`src/day1_monitor.py`](../src/day1_monitor.py) | **Mode:** monitor only, nothing is enforced

## Goal
Capture all traffic, work out its direction (incoming or outgoing) and compare each packet with a JSON rule file.

## What I built
- Sniffed packets with Scapy's `sniff()`.
- Detected the host's own IPs and labelled packets `incoming`, `outgoing` or `unknown`.
- Loaded `rules.json` (`block_ips`, `block_ports`, `allow_protocols`) and tagged every packet `[ALLOWED]` or `[BLOCKED]`.
- Logged results to `firewall_day1.log`.

## Evidence
![Live monitor output on Kali: ALLOWED lines for ARP/IPv6 noise, BLOCKED lines for TCP traffic with source port 80, and a running Allowed/Blocked counter](../screenshots/day1-monitor-output-with-counters.png)
*Live monitor output on Kali: ALLOWED lines for ARP/IPv6 noise, BLOCKED lines for TCP traffic with source port 80, and a running Allowed/Blocked counter*

The `BLOCKED` lines are packets from `34.107.221.82` with source port `http`, which matched the `block_ports: [80]` rule. The counter line shows 777 allowed and 73 blocked at that moment.

## Observations
- Most traffic on a quiet host is ARP and IPv6 neighbour discovery, so later days filter that noise.
- Rule matching checks the packet's **source** port only. Blocking a service you connect *to* needs the destination port, which Day 5 adds.

---
[Back to project README](../README.md)
