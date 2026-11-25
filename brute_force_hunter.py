#!/usr/bin/env python3
"""
brute_force_hunter.py - find brute-force attacks, password sprays and
"failed then succeeded" logins in Linux auth.log files.

Usage:
    python3 brute_force_hunter.py /var/log/auth.log
    python3 brute_force_hunter.py samples/sample_auth.log --threshold 5 --window 10 --csv report.csv

Detections (MITRE ATT&CK):
    BRUTE FORCE      one IP, many failed logins in a short window      T1110.001
    PASSWORD SPRAY   one IP, failed logins against many usernames      T1110.003
    SUCCESS AFTER    an IP that failed many times, then logged in      T1110 -> possible compromise
"""

import argparse
import csv
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# Examples of the lines we match:
# Nov 25 10:01:02 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 52211 ssh2
# Nov 25 10:01:09 web01 sshd[1240]: Failed password for invalid user test from 203.0.113.5 port 52230 ssh2
# Nov 25 10:05:44 web01 sshd[1301]: Accepted password for admin from 203.0.113.5 port 52400 ssh2
LINE_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}).*sshd\[\d+\]:\s"
    r"(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)


def parse(path, year):
    """Yield (time, result, user, ip) for every SSH login line in the file."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = LINE_RE.search(line)
            if not m:
                continue
            ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
            yield ts, m["result"], m["user"], m["ip"]


def max_in_window(times, window):
    """Largest number of events that fall inside any single `window` (sliding window)."""
    times = sorted(times)
    best, start = 0, 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def hunt(events, threshold, window_min, spray_users):
    window = timedelta(minutes=window_min)
    fails = defaultdict(list)          # ip -> [times]
    users_tried = defaultdict(set)     # ip -> {usernames}
    successes = defaultdict(list)      # ip -> [(time, user)]

    for ts, result, user, ip in events:
        if result == "Failed":
            fails[ip].append(ts)
            users_tried[ip].add(user)
        else:
            successes[ip].append((ts, user))

    findings = []
    for ip, times in fails.items():
        burst = max_in_window(times, window)
        if burst >= threshold:
            findings.append({"ip": ip, "detection": "BRUTE FORCE", "mitre": "T1110.001",
                             "detail": f"{burst} failed logins within {window_min} min ({len(times)} total)"})
        if len(users_tried[ip]) >= spray_users:
            findings.append({"ip": ip, "detection": "PASSWORD SPRAY", "mitre": "T1110.003",
                             "detail": f"failed logins against {len(users_tried[ip])} usernames: "
                                       + ", ".join(sorted(users_tried[ip])[:8])})
        for ts, user in successes.get(ip, []):
            prior = sum(1 for t in times if t < ts)
            if prior >= threshold:
                findings.append({"ip": ip, "detection": "SUCCESS AFTER FAILURES", "mitre": "T1110",
                                 "detail": f"'{user}' logged in at {ts:%H:%M:%S} after {prior} failures - "
                                           "possible compromise, investigate now"})
    order = {"SUCCESS AFTER FAILURES": 0, "BRUTE FORCE": 1, "PASSWORD SPRAY": 2}
    findings.sort(key=lambda f: order[f["detection"]])
    return findings, fails


def main():
    p = argparse.ArgumentParser(description="Hunt for SSH brute force in auth.log")
    p.add_argument("logfile")
    p.add_argument("--threshold", type=int, default=5, help="failed logins that count as brute force (default 5)")
    p.add_argument("--window", type=int, default=10, help="time window in minutes (default 10)")
    p.add_argument("--spray-users", type=int, default=4, help="distinct usernames that count as a spray (default 4)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="auth.log has no year; default this year")
    p.add_argument("--csv", help="also write findings to this CSV file")
    args = p.parse_args()

    try:
        events = list(parse(args.logfile, args.year))
    except FileNotFoundError:
        sys.exit(f"File not found: {args.logfile}")
    if not events:
        sys.exit("No SSH login lines found. Is this an auth.log file?")

    findings, fails = hunt(events, args.threshold, args.window, args.spray_users)

    print(f"Parsed {len(events)} SSH login events from {args.logfile}\n")
    print("Top source IPs by failed logins:")
    for ip, n in Counter({ip: len(t) for ip, t in fails.items()}).most_common(5):
        print(f"  {ip:<18} {n}")
    print()
    if not findings:
        print("No brute force detected at these thresholds.")
    for f in findings:
        print(f"[{f['detection']}] {f['ip']} ({f['mitre']}): {f['detail']}")

    if args.csv and findings:
        with open(args.csv, "w", newline="", encoding="utf-8") as out:
            w = csv.DictWriter(out, fieldnames=["ip", "detection", "mitre", "detail"])
            w.writeheader()
            w.writerows(findings)
        print(f"\nWrote {len(findings)} findings to {args.csv}")


if __name__ == "__main__":
    main()
