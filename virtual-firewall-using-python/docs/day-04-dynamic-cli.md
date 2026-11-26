# Day 4: Dynamic CLI firewall

**Script:** [`src/day4_dynamic_cli.py`](../src/day4_dynamic_cli.py) | **Mode:** enforcing (needs root)

## Goal
Manage rules while the firewall is running, with changes applied to iptables immediately and saved to `rules.json`.

## What I built
- A `firewall>` prompt with `list`, `add|remove ip|port|protocol <value>` and `exit`.
- A sniffer thread with a BPF filter of `ip`, which removes the IPv6 neighbour-discovery noise.
- Input validation (port range 1 to 65535, duplicate checks) and clean-up on Ctrl+C.

## Evidence
![CLI session: add ip 192.168.1.8, add port 22 and add protocol ICMP, each followed by "Applied iptables rules"](../screenshots/day4-dynamic-cli-session.png)
*CLI session: add ip 192.168.1.8, add port 22 and add protocol ICMP, each followed by "Applied iptables rules"*

![rules.json after the session, persisted to disk](../screenshots/day4-rules-json-saved.png)
*rules.json after the session, persisted to disk*

## Troubleshooting seen in the session
The first line of the session shows `Error loading rules.json: Expecting ',' delimiter`. A hand-edited `rules.json` was invalid JSON, so the script started with empty rules (`list` shows empty lists) instead of crashing. The later rules.json screenshots show valid JSON.

## Known risk
`apply_rules()` runs `iptables -F`, which flushes **all** rules in the filter table, not only this program's. Fine on a throwaway lab VM, but on a real host it would remove other rules. Day 2's approach of adding and deleting only its own rules is safer.

---
[Back to project README](../README.md)
