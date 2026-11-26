# Day 2: Enforcing firewall with iptables

**Script:** [`src/day2_enforce_iptables.py`](../src/day2_enforce_iptables.py) | **Mode:** enforcing (needs root)

## Goal
Turn the rules into kernel-level blocks with `iptables`, log activity and clean up on exit.

## What I built
- `block_ip`, `block_port` (TCP and UDP) and `block_icmp`, each adding `INPUT` and `OUTPUT` DROP rules.
- A check with `iptables -C` before adding, so rules are not duplicated.
- A SIGINT/SIGTERM handler that deletes only the rules the script added.

## Evidence
![Script start-up: rules loaded and iptables rules added for 192.168.1.7, port 80 (tcp and udp) and ICMP](../screenshots/day2-iptables-rules-added.png)
*Script start-up: rules loaded and iptables rules added for 192.168.1.7, port 80 (tcp and udp) and ICMP*

Note: this run's ICMP rules used `--icmp-type 8` (echo request only), slightly narrower than the version of the script in this repo, which drops all ICMP.

![curl to 192.168.1.7 fails immediately: "Could not connect to server"](../screenshots/day2-curl-blocked.png)
*curl to 192.168.1.7 fails immediately: "Could not connect to server"*

![iptables -L -v -n under watch: the ICMP DROP rule on the OUTPUT chain has counted 159 packets](../screenshots/day2-iptables-counters.png)
*iptables -L -v -n under watch: the ICMP DROP rule on the OUTPUT chain has counted 159 packets*

![Adding an OUTPUT ICMP DROP rule by hand, then ping 8.8.8.8](../screenshots/day2-icmp-rule-and-ping.png)
*Adding an OUTPUT ICMP DROP rule by hand, then ping 8.8.8.8*

## Observations
- The DROP counters rising confirm the kernel, not Python, is blocking the traffic.
- The detected local IPs were `127.0.1.1`, `127.0.0.1` and `0.0.0.0`, because the hostname resolves to a loopback address. As a result the monitor labels real traffic `unknown` for direction. Using the interface's real address would fix this.

---
[Back to project README](../README.md)
