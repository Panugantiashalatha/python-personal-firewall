# Personal Firewall in Python

![Python](https://img.shields.io/badge/python-3-blue) ![Scapy](https://img.shields.io/badge/scapy-packet%20sniffing-informational) ![iptables](https://img.shields.io/badge/iptables-enforcement-success) ![Lab](https://img.shields.io/badge/lab-Kali%20Linux-orange)

A host-based firewall built over six days using Python, Scapy and `iptables`. It monitors traffic, matches packets against JSON rules, enforces blocks at kernel level, lets rules be changed live from a CLI, and analyses its own logs. Each day has a write-up with screenshots from a Kali Linux lab.

**Author:** Asha Latha Panuganti | MSc Cyber Security, Aston University

![Day 3 GUI with live log and Allowed vs Blocked chart](screenshots/day3-gui-live-log-and-chart.png)
*Day 3: Tkinter GUI with blocked IP and port lists, live log and a live traffic chart.*

> Built and tested on my own Kali Linux lab VM. Do not run it on a machine you rely on: some versions change `iptables` rules (see [Scope and safety](#scope-and-safety)).

---

## What this project shows

- **Packet inspection:** sniffing with Scapy and classifying IP, TCP, UDP and ICMP traffic.
- **Kernel-level enforcement:** generating and removing `iptables` DROP rules for IPs, ports and ICMP, then checking the packet counters.
- **Rule management:** a JSON rule file edited live from a CLI or a GUI.
- **Logging and analysis:** timestamped allow and block logs and a script that summarises them.
- **Honest verification:** the write-ups include a JSON error, a duplicate-rule bug and a day where traffic was only labelled, not blocked.

## How it works

```
 network traffic
       |
   Scapy sniff()  --> direction + rule match --> [ALLOWED]/[BLOCKED] --> firewall.log
       |                        ^                                          |
   rules.json  <-- CLI / GUI ---+                                  Day 6 log analysis
       |
   iptables DROP rules (Days 2 to 4)  -->  kernel blocks the packet
```

## Results at a glance

| Day | What was added | Mode | Evidence |
|---|---|---|---|
| [1](docs/day-01-monitoring.md) | Sniffing, direction detection, rule matching | Monitor only | Live ALLOWED/BLOCKED output with counters |
| [2](docs/day-02-enforcing-iptables.md) | `iptables` rules for IP, port and ICMP; clean-up on exit | Enforcing | Rules added, `curl` blocked, DROP counters rising |
| [3](docs/day-03-gui.md) | Tkinter GUI, live log, live chart | Enforcing | GUI, ping and curl failing, log tail |
| [4](docs/day-04-dynamic-cli.md) | `firewall>` CLI to add, remove and list rules live | Enforcing | CLI session, saved `rules.json` |
| [5](docs/day-05-persistent-cli.md) | Persistent rules, noise filtering, packet log | Monitor and log | CLI monitor, rules, limitation shown |
| [6](docs/day-06-log-analysis.md) | Log analysis and bar chart | Analysis | 7,940 allowed, 48 blocked, per-IP chart |

## Start here

1. **[Day 2](docs/day-02-enforcing-iptables.md)**: the core idea, with a rule going into the kernel and `curl` failing.
2. **[Day 4](docs/day-04-dynamic-cli.md)**: live rule management with persistence.
3. **[Day 5](docs/day-05-persistent-cli.md)**: includes what the tool does *not* enforce.

## Skills demonstrated

| Area | Where |
|---|---|
| Python scripting and CLI design | Days 1 to 6 |
| Packet capture and protocol analysis (Scapy) | Days 1 to 5 |
| Linux firewalling with `iptables` | Days 2 to 4 |
| Network testing with `ping`, `curl` and counters | Days 2 to 4 |
| GUI and live charting (Tkinter, matplotlib) | Days 3, 6 |
| Log analysis | Day 6 |
| Debugging and troubleshooting | Days 4, 5 |

## Quick start

```bash
git clone https://github.com/Panugantiashalatha/virtual-firewall-using-python.git
cd virtual-firewall-using-python
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp config/rules.example.json rules.json

# Enforcing version with a live CLI (needs root; Kali lab VM only)
sudo ./venv/bin/python src/day4_dynamic_cli.py
firewall> add ip 192.168.1.8
firewall> list
firewall> exit
```

Verify from another terminal:

```bash
sudo iptables -L -v -n --line-numbers   # DROP counters rise as traffic is blocked
curl http://<blocked-ip>                # should fail
```

## What this project does not show

- **No GUI source.** The Day 3 GUI file is not in this repo, only its screenshots.
- **Day 5 and Day 6 do not enforce.** They label packets from `rules.json` and log them; only Days 2 to 4 call `iptables`. A Day 5 screenshot shows `ping 8.8.8.8` still getting replies.
- **Direction detection is weak.** The hostname resolved to `127.0.1.1`, so real traffic was labelled `unknown` (Day 2 screenshot).
- **Early versions match source ports only,** so they catch replies from a blocked service rather than requests to it. `iptables` rules use destination ports.
- **IPv4 only for enforcement,** and only ICMP is supported as a protocol block.
- **Day 4 flushes all `iptables` rules** (`iptables -F`), not just its own.
- No automated tests, and no stateful inspection, rate limiting or logging of `iptables` drops.

## Repository map

```
README.md
requirements.txt
config/rules.example.json     Example rules (block_ips, block_ports, block_protocols)
src/
  day1_monitor.py             Sniff, label, log
  day2_enforce_iptables.py    Enforce with iptables, clean up on exit
  day4_dynamic_cli.py         Live CLI, immediate iptables updates
  day5_persistent_cli.py      Persistent rules, monitor and log
  day6_log_analysis.py        Summarise firewall.log, bar chart
docs/day-01 ... day-06        Write-up and screenshots for each day
screenshots/                  Evidence images
```

## Scope and safety

Educational project, run only on systems you own. Scripts need root and the Day 4 script flushes the `iptables` filter table. If you lose connectivity, run `sudo iptables -F` to remove all rules.

## Author

**Asha Latha Panuganti**
MSc Cyber Security, Aston University
[GitHub](https://github.com/Panugantiashalatha) | [LinkedIn](#)

## License

MIT
