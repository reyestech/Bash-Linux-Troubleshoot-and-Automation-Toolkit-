
<p align="center">
  <img src="https://github.com/user-attachments/assets/5bbc84f5-5fed-47de-a08c-9f5ac7db3164" width="70%" alt="image">
</p>

---

# Bash-Linux-Troubleshoot-and-Automation-Toolkit

## **Intro**
**Overview**
Effective Linux system administration and cybersecurity require prompt diagnostics, comprehensive visibility, and intelligent automation. This repository comprises a collection of Bash scripts designed to empower Linux administrators, DevOps engineers, and security teams with immediate troubleshooting capabilities. These scripts are designed to capture system metrics, diagnose issues, automate health checks, and enhance operational awareness, mostly with standard Linux utilities.

This toolkit is particularly suitable for system administrators managing Linux servers, professionals learning Linux system administration, and experienced IT professionals seeking lightweight and reliable utilities for live incident response or root cause analysis. Each script is modular, well-documented, parameterizable, and safe for use across various Linux distributions on servers, workstations, or virtual machines.

This repository delivers a curated **suite of 12 Bash scripts** that empower system administrators, DevOps engineers, and security responders to:

* 🔍 **Capture critical evidence** within seconds.
* 🛠️ **Pinpoint misconfigurations** before they snowball.
* 🤖 **Automate routine hygiene tasks** so you can focus on higher‑value work.

Each script is:

* **Light on dependencies** – mostly built-in Linux tools. `ClamAV`, `debsums`, and `traceroute` are the exceptions.
* **Parameter‑driven** – easily tailored to your environment.
* **Comment‑rich** – ready for learning, audits, and pull‑requests.

Whether you are a junior engineer looking to access all the included scripts immediately or a hiring manager scanning for actionable skills, this toolkit showcases **practical Bash scripting**.

<details>
<summary><strong>📚 Table of Contents — click to expand</strong></summary>

* [Quick‑Start](#-quickstart-guide)
* [Script‑Catalogue](#scriptcatalogue)

  1. [collect\_system\_logs.sh](#1️⃣-collect_system_logssh)
  2. [check\_system\_integrity.sh](#2️⃣-check_system_integritysh)
  3. [get\_active\_connections.sh](#3️⃣-get_active_connectionssh)
  4. [system\_health\_snapshot.sh](#4️⃣-system_health_snapshotsh)
  5. [detect\_bruteforce\_logons.sh](#5️⃣-detect_bruteforce_logonssh)
  6. [get\_listening\_ports.sh](#6️⃣-get_listening_portssh)
  7. [audit\_local\_admin\_members.sh](#7️⃣-audit_local_admin_memberssh)
  8. [run\_antivirus\_scan.sh](#8️⃣-run_antivirus_scansh)
  9. [test\_network\_connectivity.sh](#9️⃣-test_network_connectivitysh)
  10. [export\_firewall\_rules.sh](#-export_firewall_rulessh)
  11. [schedule\_automated\_system\_updates.sh](#1️⃣1️⃣-schedule_automated_system_updatessh)
  12. [rotate\_and\_archive\_logs.sh](#1️⃣2️⃣-rotate_and_archive_logssh)
* [Conclusion](#conclusion)

</details>

---

## Guide

### 📚 Quick‑Start-Guide

To get started with the toolkit, clone the repository to your local machine using git. This toolkit allows you to access all of the included scripts immediately. Once downloaded, navigate into the directory and make the scripts executable using chmod. You can then run any script directly from your terminal by calling its filename with a period (.) at the beginning. 

These scripts are designed to be portable, and most need nothing extra installed, making them ideal for environments with limited internet access or strict security controls. They are suitable for use on laptops, servers, and virtual machines. Most scripts include comments and examples to help new users understand their purpose and structure.

<details>
   <summary><strong> 📋Click to View Script </strong></summary>
   

```bash
# 1. Clone the repo
git clone https://github.com/reyestech/Bash-Linux-Troubleshoot-and-Automation-Toolkit-.git
cd Bash-Linux-Troubleshoot-and-Automation-Toolkit-

# 2. Make everything executable
chmod +x Scripts/*.sh

# 3. Run any helper – e.g., grab the last 12 h of syslog + auth
sudo ./Scripts/collect_system_logs.sh --hours 12 --logs syslog,auth --output /tmp/IR
```

</details>

All helpers accept `-h | --help` and print inline docs.


---
## Script‑Catalogue

### 1️⃣ collect\_system\_logs.sh

In high-pressure incidents, every second counts, and the phrase "Logs or it did not happen" rings true. Navigating complex log files can lead to errors and delays, making collect_system_logs.sh an essential tool. This script automates the export of Syslog and journalctl files, organizing raw data into a compressed, forensics-ready archive.

Instead of juggling multiple commands, users can access a structured archive suitable for immediate SIEM import or ticket attachment. The script categorizes log sources into separate files (e.g., syslog.log.gz, auth.log.gz), allowing analysts to quickly search logs with zgrep, input clean data into tools like Splunk, and compare collections to identify critical changes.

#### How it works

* Accepts `--hours`, `--logs` (comma‑separated), `--journal_unit`, and `--output`.
* Auto‑creates the destination folder.
* For classic files, it uses an **awk date filter** (no brittle `sed` hacks).
* For systemd services, it calls `journalctl --since`.
* Compresses each log with `gzip -9` to save bandwidth when copying.

#### Usage Example

```bash
# Last 24 h of syslog + auth
./collect_system_logs.sh --hours 24 --logs syslog,auth --output /var/tmp/incident_logs

# Everything SSHD wrote in the past 2 days
./collect_system_logs.sh --journal_unit sshd --since "2 days ago" --output /var/tmp/ssh_logs
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>

```bash
#!/usr/bin/env bash
# Saves recent log lines to compressed files you can attach to a ticket.
#
# Usage:  sudo ./collect_system_logs.sh [--hours N] [--logs syslog,auth] [--output DIR]
#         sudo ./collect_system_logs.sh --journal_unit ssh --since "2 days ago" [--output DIR]
# Read-only. Most logs need sudo.

set -euo pipefail

HOURS=24; LOGS="syslog"; OUT="$(pwd)/Logs"; UNIT=""; SINCE=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --hours)        HOURS="$2"; shift 2;;
    --logs)         LOGS="$2";  shift 2;;
    --output)       OUT="$2";   shift 2;;
    --journal_unit) UNIT="$2";  shift 2;;
    --since)        SINCE="$2"; shift 2;;
    -h|--help)      sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0;;
    *) echo "Unknown option: $1 (try --help)"; exit 1;;
  esac
done
mkdir -p "$OUT"

if [[ -n $UNIT ]]; then
  journalctl -u "$UNIT" --since "${SINCE:-$HOURS hours ago}" --no-pager | gzip -9 > "$OUT/${UNIT}.journal.gz"
  echo "✓ exported journal for $UNIT"
  exit 0
fi

# Every timestamp becomes YYYYMMDDHHMMSS, so lines compare correctly across months.
start="$(date -d "-$HOURS hours" +%Y%m%d%H%M%S)"
today="$(date +%Y%m%d)"

IFS=',' read -ra FILES <<< "$LOGS"
for f in "${FILES[@]}"; do
  path="/var/log/$f"
  [[ -f $path ]] || path="/var/log/$f.log"        # "auth" means auth.log
  [[ -f $path ]] || { echo "! /var/log/$f not found"; continue; }

  awk -v start="$start" -v today="$today" '
    BEGIN {
      split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", m)
      for (i in m) month[m[i]] = i
      year = substr(today, 1, 4)
    }
    $1 ~ /^[0-9][0-9][0-9][0-9]-/ {               # 2026-12-28T09:15:00 style
      t = substr($1, 1, 19); gsub(/[^0-9]/, "", t)
    }
    $1 in month {                                 # Dec 28 09:15:00 style, which has no year
      clock = $3; gsub(/:/, "", clock)
      day = sprintf("%02d%02d", month[$1], $2)
      t = (day > substr(today, 5) ? year - 1 : year) day clock
    }
    t >= start                                    # lines with no timestamp follow the one above
  ' "$path" | gzip -9 > "$OUT/${f%.log}.log.gz"
  echo "✓ exported $path"
done
```

</details>


---

### 2️⃣ check\_system\_integrity.sh

Package or file integrity drift often precedes outages and breaches. This script combines RPM -Va and DEBsums checks, consolidates the results into a timestamped report, and highlights unexpected hashes or permissions, allowing you to intervene before minor deviations escalate into service-stopping incidents.

Beyond vendor packages, the tool can be extended to snapshot hashes of bespoke configuration files such as /etc/ssh/sshd_config, providing an extra guardrail against silent backdoors or well-intentioned but undocumented changes. Pair it with a nightly cron to create a tamper-evident audit trail.


#### How it works

* Detects distro via `/etc/os-release`.
* If Debian‑based: ensures `debsums` is installed; else prompts.
* If RPM‑based: runs `rpm -Va`.
* Saves anomalies to `integrity_YYYYMMDD.txt` in `$PWD`.
* Emits a simple verdict (`✔ OK` vs `⚠ Issues found`).

#### Usage Example

```bash
sudo ./check_system_integrity.sh
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>

```bash
#!/usr/bin/env bash
# Checks installed packages for files that were changed, and saves a report.
#
# Usage:  sudo ./check_system_integrity.sh
# Read-only. Debian and Ubuntu need the debsums package.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

LOG="integrity_$(date +%Y%m%d).txt"
source /etc/os-release

# Both tools return an error code when they find changes. "|| true" keeps the
# script going so it can tell you about them.
if [[ "$ID ${ID_LIKE:-}" =~ (debian|ubuntu) ]]; then
  command -v debsums >/dev/null || { echo "Install debsums: sudo apt install debsums"; exit 1; }
  debsums -c > "$LOG" || true
else
  rpm -Va > "$LOG" || true
fi

if [[ -s $LOG ]]; then
  echo "⚠ Issues found ($(wc -l < "$LOG")) – see $LOG"
else
  echo "✔ Integrity OK"
fi
```

</details>

---

### 3️⃣ get\_active\_connections.sh

Command and control beacons leave unmistakable footprints as ESTABLISHED sockets. This helper surfaces every outbound TCP session, correlating remote endpoints with the owning process and user account. The result is a sortable list ideal for rapid threat-hunt filtering or bandwidth-hog investigations.

For defenders, it highlights suspicious destinations and exposes covert data exfiltration. For operators, it quickly identifies runaway services or misconfigured daemons saturating network links, without the overhead of full-stack profilers.

For threat hunts, it highlights suspicious destinations; for operations, it surfaces rogue processes hogging resources.

#### How it works

* Reads `ss -tnp`, which comes with most Linux systems.
* Filters on `ESTABLISHED` state.
* Parses the PID/command and maps it to the username.
* Sorts by remote host for coherence.

#### Usage Example

```bash
./get_active_connections.sh | grep -E "\b443\b"
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>

```bash
#!/usr/bin/env bash
# Lists established TCP connections with the program and user behind each one.
#
# Usage:  ./get_active_connections.sh
# Read-only. Uses sudo so it can see every user's programs.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

# ss shows the program like this: users:(("sshd",pid=700,fd=4))
pattern='"([^"]+)",pid=([0-9]+)'

printf "%-26s %-26s %-10s %s\n" LOCAL REMOTE USER PROGRAM
sudo ss -Htnp state established | while read -r _ _ from to info; do
  name="-"; user="-"
  if [[ $info =~ $pattern ]]; then
    name="${BASH_REMATCH[1]}"
    user="$(ps -o user= -p "${BASH_REMATCH[2]}" 2>/dev/null || echo "-")"
  fi
  printf "%-26s %-26s %-10s %s\n" "$from" "$to" "$user" "$name"
done | sort -k2
```

</details>

---

### 4️⃣ system\_health\_snapshot.sh

Every effective troubleshooting session starts with a baseline. This script captures CPU load averages, memory utilisation, disk capacity, and count of pending updates in one compact report, providing an immediate pulse check on host health. Store successive snapshots to quantify the impact of tuning or to satisfy change approval evidence requirements.

Because it relies solely on ubiquitous GNU utilities (uptime, free, df, and package managers), the script executes consistently across distributions and even minimal recovery environments, providing dependable metrics regardless of where it is run.

> Capture CPU load, memory, disk, and pending updates in one shot.

#### How it works

* CPU: `uptime` for 1/5/15‑min load.
* Memory: `free -m`.
* Disk: `df -hT` sans tmpfs.
* Pending updates: auto‑detects `apt` or `dnf`.
* Prints a labeled report.

#### Usage Example

```bash
./system_health_snapshot.sh > before_fix.txt
# apply tuning…
./system_health_snapshot.sh > after_fix.txt
diff -u before_fix.txt after_fix.txt
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>

```bash
#!/usr/bin/env bash
# Shows CPU load, memory, disk space and waiting updates in one report.
#
# Usage:  ./system_health_snapshot.sh
# Read-only. Run it before and after a fix, then compare the two.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

echo "== CPU LOAD =="
uptime

echo; echo "== MEMORY (MB) =="
free -m

echo; echo "== DISK =="
df -hT | grep -Ev '^(tmpfs|udev)'

echo; echo "== WAITING UPDATES =="
if command -v apt >/dev/null; then
  apt list --upgradable 2>/dev/null | grep -c '/' || true
elif command -v dnf >/dev/null; then
  # dnf returns 100 when updates are waiting, which is not an error here.
  dnf -q check-update 2>/dev/null | grep -c . || true
else
  echo "Not checked (no apt or dnf here)"
fi
```

</details>

---

### 5️⃣ detect\_bruteforce\_logons.sh

SSH brute force attempts flood logs long before a compromise. This analyzer parses authentication records for failed passwords, grouping attempts by IP address and user, and then flags offenders who exceed a configurable threshold. Feed the output directly into fail2ban, firewall blocklists, or SIEM watchlists for real-time protection.

Historical reports also reveal attack trends, helping security teams justify MFA rollouts and hardening budgets with concrete data instead of anecdotal evidence.

#### How it works

* Accepts `--hours` and `--threshold`.
* Looks for "Failed password" in the journal, or in `/var/log/auth.log` if there isn't one.
* Parses IP + username with `awk`.
* Uses `uniq -c` to tally.
* Prints offenders sorted high‑to‑low.

#### Usage Example

```bash
sudo ./detect_bruteforce_logons.sh --hours 12 --threshold 20
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>

```bash
#!/usr/bin/env bash
# Finds addresses with many failed SSH sign-ins, grouped by address and user.
#
# Usage:  sudo ./detect_bruteforce_logons.sh [--hours N] [--threshold N]
# Read-only. Default is the last 24 hours, with 15 or more failures.

set -euo pipefail

HOURS=24; THRESH=15
while [[ $# -gt 0 ]]; do
  case $1 in
    --hours)     HOURS="$2";  shift 2;;
    --threshold) THRESH="$2"; shift 2;;
    -h|--help)   sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0;;
    *) echo "Unknown option: $1 (try --help)"; exit 1;;
  esac
done

read_log() {
  if command -v journalctl >/dev/null; then
    journalctl --since "$HOURS hours ago" --no-pager -o cat
  elif [[ -r /var/log/auth.log ]]; then
    echo "No journal here, so this checks all of /var/log/auth.log." >&2
    cat /var/log/auth.log
  else
    echo "No journal or /var/log/auth.log found." >&2
  fi
}

# A line looks like: Failed password for invalid user bob from 203.0.113.9 port 5022 ssh2
found="$(read_log | awk '
    /Failed password for/ {
      for (i = 2; i < NF; i++) if ($i == "from") { user = $(i-1); ip = $(i+1) }
      print ip, user
    }' | sort | uniq -c | sort -rn |
  awk -v t="$THRESH" '$1 >= t { printf "%s attempts\tIP:%s\tUser:%s\n", $1, $2, $3 }')"

echo "${found:-No address reached $THRESH failed sign-ins.}"
```

</details>

---

### 6️⃣ get\_listening\_ports.sh

Unintended listening services are low-hanging fruit for attackers. This utility enumerates every TCP and UDP socket in a LISTEN state, tagging each with protocol, address, port, PID, and executable name. That clarity allows administrators to spot rogue backdoors or verify that microservices expose only authorized interfaces.

Embed it in CI smoke tests or golden image validation to enforce network surface standards automatically—no manual port audits required.

> Map every service bound to a port, crucial for detecting rogue listeners or confirming app binds

#### How it works

* Runs `ss -tulnp`.
* Extracts protocol, address\:port, PID.
* Takes the program name from the same line.
* Sorts by address.

#### Usage Example

```bash
./get_listening_ports.sh | grep 8080
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>

```bash
#!/usr/bin/env bash
# Lists open TCP and UDP ports with the program using each one.
#
# Usage:  ./get_listening_ports.sh
# Read-only. Uses sudo so it can see every user's programs.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

# ss shows the program like this: users:(("sshd",pid=700,fd=3))
pattern='"([^"]+)",pid=([0-9]+)'

printf "%-6s %-28s %-8s %s\n" PROTO ADDRESS PID PROGRAM
sudo ss -Htulnp | while read -r proto _ _ _ addr _ info; do
  name="-"; pid="-"
  if [[ $info =~ $pattern ]]; then
    name="${BASH_REMATCH[1]}"; pid="${BASH_REMATCH[2]}"
  fi
  printf "%-6s %-28s %-8s %s\n" "$proto" "$addr" "$pid" "$name"
done | sort -k2
```

</details>

---

### 7️⃣ audit\_local\_admin\_members.sh

Privilege sprawl erodes security posture. This script cross-checks UID 0 accounts and members of privileged groups (sudo, wheel) against a defined safe list, immediately flagging unauthorised admin access. Run it periodically and ship the diff to your SIEM for an iron-clad least privilege audit.

Automation here replaces error-prone manual reviews and acts as an early warning system for compromised or leftover accounts following personnel changes.


#### How it works

* UID 0 accounts from `/etc/passwd`.
* Group parsing via `getent group`.
* Compares against hard‑coded SAFE array (edit to suit).
* Prints ✅ expected vs ⚠ review.

#### Usage Example

```bash
./audit_local_admin_members.sh | grep ⚠
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>


```bash
#!/usr/bin/env bash
# Lists accounts with admin rights and flags any that aren't on your safe list.
#
# Usage:  ./audit_local_admin_members.sh
# Read-only. Edit the SAFE list below to match your system.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

SAFE=(root adminuser)

admins=( $(awk -F: '$3 == 0 { print $1 }' /etc/passwd) )
for g in sudo wheel; do
  # Most systems have only one of these groups, so a missing one is fine.
  admins+=( $(getent group "$g" | cut -d: -f4 | tr ',' ' ' || true) )
done

for u in "${admins[@]}"; do
  if [[ " ${SAFE[*]} " == *" $u "* ]]; then
    echo "✔ $u (expected)"
  else
    echo "⚠ $u (review)"
  fi
done | sort -u
```

</details>

---

### 8️⃣ run\_antivirus\_scan.sh

Contrary to myth, Linux malware exists, and unchecked file Servers can become propagation hubs. This wrapper triggers a recursive, low-noise ClamAV scan, logs findings, and summarises infections in a single line so health monitors or cron mail can pick them up instantly.

Use it to vet user uploads, sweep build artifacts before CI promotion, or validate cloud images pre-deployment without relying on heavier commercial agents.

Invoke **ClamAV** (or substitute with your preferred engine) on demand, then parse a clean summary.

#### How it works

* Checks for `clamscan` binary.
* Accepts optional target path; defaults to `/`.
* Logs to a timestamped file.
* Prints a clear result: clean, threats found, or scan error.

#### Usage Example

```bash
sudo ./run_antivirus_scan.sh /var/www
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>

```bash
#!/usr/bin/env bash
# Scans a folder with ClamAV, saves the log and gives a clear result.
#
# Usage:  sudo ./run_antivirus_scan.sh [FOLDER]
# Read-only. Scans everything (/) if you don't name a folder. Needs ClamAV.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

TARGET="${1:-/}"
LOG="clamscan_$(date +%Y%m%d_%H%M).log"
command -v clamscan >/dev/null || { echo "Install ClamAV first"; exit 1; }

# clamscan returns 0 for clean, 1 when it finds something, and 2 for an error.
result=0
clamscan -ri "$TARGET" | tee "$LOG" || result=$?

case $result in
  0) echo "✔ No threats detected";;
  1) echo "⚠ Threats found – see $LOG";;
  *) echo "✖ The scan had errors – see $LOG";;
esac
```

</details>

---

### 9️⃣ test\_network\_connectivity.sh

When someone says "the network is down," the first job is finding out where it stops. This script pings each target and shows the average response time. If one doesn't answer, it traces the path and shows the last hop that did.

Use it to tell a problem on your own network from one farther out before you open a ticket.

> Differentiate local, LAN, or WAN problems using `ping` and `traceroute`.

#### How it works

* Built‑in TARGETS array (edit) or pass args.
* Pings with 4 probes + 2‑sec timeout.
* If unreachable, runs `traceroute -n` up to 20 hops.
* Prints reachability, RTT, and the last hop that answered.

#### Usage Example

```bash
./test_network_connectivity.sh github.com 8.8.8.8
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>

```bash
#!/usr/bin/env bash
# Pings one or more targets. If one doesn't answer, shows where the path stops.
#
# Usage:  ./test_network_connectivity.sh [TARGET ...]
# Read-only. With no targets, it checks two public addresses and github.com.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

TARGETS=("$@")
[[ ${#TARGETS[@]} -eq 0 ]] && TARGETS=(8.8.8.8 1.1.1.1 github.com)

for t in "${TARGETS[@]}"; do
  if reply="$(ping -c4 -W2 "$t" 2>/dev/null)"; then
    rtt="$(awk -F/ 'END { print $5 " ms" }' <<< "$reply")"
    echo "✔ $t reachable – avg RTT $rtt"
  elif command -v traceroute >/dev/null; then
    # Keep the last hop that answered. A hop that didn't shows up as "*".
    hop="$(traceroute -n -m 20 "$t" 2>/dev/null | awk 'NR > 1 && $2 != "*" { h = $2 } END { print h }' || true)"
    echo "✖ $t unreachable – last hop that answered: ${hop:-none}"
  else
    echo "✖ $t unreachable (install traceroute to see where it stops)"
  fi
done
```

</details>

---

### 🔟 export\_firewall\_rules.sh

Firewall rules drift over time through updates, hot fixes, and human edits. This helper snapshots the current iptables or nftables ruleset to a timestamped file for backup, peer review, or compliance archives, ensuring you can always roll back or audit historical changes without having to comb through shell history.
Please make sure to automate it post-deployment so every change to the infrastructure has an accompanying rule export under version control.

> Track rule drift by exporting iptables/nftables to a file you can restore or audit.

#### How it works

* Checks for `nft`, else `iptables-save`.
* Emits to `firewall_YYYYMMDD_HHMM.rules`.

#### Usage Example

```bash
sudo ./export_firewall_rules.sh
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>


```bash
#!/usr/bin/env bash
# Saves the current firewall rules to a dated file, so you can compare them later.
#
# Usage:  sudo ./export_firewall_rules.sh
# Read-only.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

OUT="firewall_$(date +%Y%m%d_%H%M).rules"

# nft goes first because it also shows rules that iptables-save can miss.
if command -v nft >/dev/null; then
  sudo nft list ruleset > "$OUT"
elif command -v iptables-save >/dev/null; then
  sudo iptables-save > "$OUT"
else
  echo "No supported firewall found"; exit 1
fi
echo "✓ Rules saved to $OUT"
```

</details>

---

### 1️⃣1️⃣ schedule\_automated\_system\_updates.sh

Timely patching thwarts the majority of commodity exploits. This script installs a root-owned weekly cron job that runs unattended upgrades with full logging, turning patch management from an intermittent task into a set-and-forget baseline.
Coupled with log shipping, it yields a verifiable patch compliance trail without the need for heavy management platforms on every host.

> Unpatched boxes invite 0‑days. This helper installs a root-owned weekly cron that runs unattended updates and logs the output.

#### How it works

* Writes `/etc/cron.weekly/auto_update` with distro‑aware commands.
* Logs to `/var/log/auto_update.log`.

#### Usage Example

```bash
sudo ./schedule_automated_system_updates.sh
```

<details>
   <summary><strong> 📋Click to View Script </strong></summary>

```bash
#!/usr/bin/env bash
# Adds a weekly job that installs updates and logs what it did.
#
# Usage:  sudo ./schedule_automated_system_updates.sh
# This script makes a change. To undo it:  sudo rm /etc/cron.weekly/auto_update

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

CRON="/etc/cron.weekly/auto_update"

sudo tee "$CRON" >/dev/null <<'EOS'
#!/bin/bash
exec > /var/log/auto_update.log 2>&1
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update && apt-get -y dist-upgrade
elif command -v dnf >/dev/null; then
  dnf -y upgrade --refresh
fi
EOS
sudo chmod +x "$CRON"
echo "✓ Weekly auto-update scheduled ($CRON)"
```

</details>

---

### 1️⃣2️⃣ rotate\_and\_archive\_logs.sh

Log bloat can crash services faster than almost any other resource issue. This helper scans for files larger than 50 MB in /var/log, compresses them into an archive directory, and safely truncates the originals—emulating logrotate when the utility is absent or misconfigured.
Ideal for containers or IoT devices with limited storage, the script keeps critical logs available while ensuring disk usage stays well below panic thresholds.

> Prevent log partitions from filling by compressing logs that are 50 MB or larger and shipping them to an archive folder.

#### How it works

* Default source `/var/log` and dest `/var/log/archive` (edit vars).
* Finds large files not already `.gz`, and skips the systemd journal and sign-in records.
* `gzip -c` to archive; truncates original with `: > file`.
* Puts the folder and time in each archive name, so nothing gets overwritten.

#### Usage Example

```bash
sudo ./rotate_and_archive_logs.sh
```

<details>
   <summary><strong> 📋Click to View Scripts </strong></summary>

```bash
#!/usr/bin/env bash
# Compresses log files over 50 MB into an archive folder, then empties the originals.
#
# Usage:  sudo ./rotate_and_archive_logs.sh
# This script makes changes. It skips the systemd journal and sign-in records,
# because emptying those would damage them.

set -euo pipefail
[[ ${1:-} =~ ^(-h|--help)$ ]] && { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

SRC=/var/log; DST=/var/log/archive; SIZE=50M
STAMP="$(date +%Y%m%d_%H%M%S)"
mkdir -p "$DST"

find "$SRC" -type f -size +"$SIZE" ! -name '*.gz' ! -path "$DST/*" ! -path "$SRC/journal/*" \
     ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog' -print0 |
while IFS= read -r -d '' f; do
  # The folder and time go in the name, so one archive never overwrites another.
  name="${f#"$SRC"/}"
  archive="$DST/${name//\//_}_$STAMP.gz"

  if gzip -c "$f" > "$archive"; then
    : > "$f"
    echo "Rotated $f"
  else
    rm -f "$archive"
    echo "! Could not archive $f, so it was left alone"
  fi
done
```

</details>

---

## **Conclusion**

The Bash-Linux-Troubleshoot Toolkit is a practical resource for professionals and learners focused on quick, precise, and simple Linux administration. Each script is designed to help users identify and resolve issues using reliable tools on most Linux systems. This toolkit is beneficial for a variety of users, from junior engineers managing their first server to security analysts tackling threats and IT managers empowering their teams.

In addition to its practical applications, it serves as an educational tool for recruiters, mentors, and contributors to adapt to changing infrastructure needs. The toolkit is versatile and extensible, emphasizing clear and actionable scripting. We hope it becomes an essential part of your operational playbook and inspires the development of automation solutions. Your feedback and collaboration are welcome to enhance this resource for the open-source and IT communities.

⭐ Star the repository if you find it helpful, and open an issue if you find a bug or want a new feature.


🔍 — Happy hunting and automate *all* the things! 
