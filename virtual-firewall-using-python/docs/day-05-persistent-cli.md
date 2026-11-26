# Day 5: Persistent and interactive CLI

**Script:** [`src/day5_persistent_cli.py`](../src/day5_persistent_cli.py) | **Mode:** monitor and log only

## Goal
Make rules persistent, reduce log noise and write a log that can be analysed afterwards.

## What I built
- `list`, `add`, `remove`, `monitor` and `exit` commands, with rules saved to `rules.json`.
- Matching on source and destination IPs and on source and destination ports, plus protocol (ICMP, TCP, UDP).
- Broadcast and multicast packets ignored, and a BPF filter that drops SSDP (1900) and port 15600 chatter.
- Every packet logged to `firewall.log` as `[ALLOWED]` or `[BLOCKED]`.

## Evidence
![CLI start-up, list of rules, then monitor: ICMP packets between 192.168.1.7 and 8.8.8.8 labelled BLOCKED](../screenshots/day5-cli-monitor-blocked-icmp.png)
*CLI start-up, list of rules, then monitor: ICMP packets between 192.168.1.7 and 8.8.8.8 labelled BLOCKED*

![rules.json showing port 22 listed twice, an early bug](../screenshots/day5-rules-json-duplicate-port.png)
*rules.json showing port 22 listed twice, an early bug*

![remove port 22, list and exit](../screenshots/day5-remove-port-and-exit.png)
*remove port 22, list and exit*

## Important limitation
This version **classifies and logs** packets; it does not call iptables. The next screenshot shows `ping 8.8.8.8` still receiving replies, which is consistent with that: the packets were labelled `BLOCKED` in the log but not dropped. Real enforcement is in the Day 2 and Day 4 scripts.

![ping 8.8.8.8: 3 sent, 3 received, 0% packet loss](../screenshots/day5-ping-8-8-8-8-replies.png)
*ping 8.8.8.8: 3 sent, 3 received, 0% packet loss*

## Fixed
Duplicate rule entries are now prevented by the `not in` checks in the script.

---
[Back to project README](../README.md)
