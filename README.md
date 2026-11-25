# brute-force-hunter

A Python script that reads a Linux `auth.log` and finds three kinds of SSH attack, each mapped to MITRE ATT&CK:

| Detection | What it means | ATT&CK |
|---|---|---|
| **BRUTE FORCE** | one IP, many failed logins inside a short time window | T1110.001 |
| **PASSWORD SPRAY** | one IP, failed logins against many different usernames | T1110.003 |
| **SUCCESS AFTER FAILURES** | an IP that failed many times and then **logged in** | T1110: possible compromise |

"Success after failures" is listed first in the output because it's the one that needs action now: the attacker may already be in.

## Usage

```bash
python3 brute_force_hunter.py /var/log/auth.log
python3 brute_force_hunter.py samples/sample_auth.log --year 2026 --csv report.csv
```

| Option | Default | Meaning |
|---|---|---|
| `--threshold` | 5 | failed logins that count as brute force |
| `--window` | 10 | time window in minutes |
| `--spray-users` | 4 | distinct usernames that count as a spray |
| `--year` | this year | `auth.log` lines have no year |
| `--csv` | none | also write findings to a CSV |

No third-party libraries: standard library only (`re`, `collections`, `datetime`, `csv`, `argparse`).

## Test data

`samples/sample_auth.log` is **synthetic** test data I generated, using RFC 5737 documentation IPs (`203.0.113.x`, `198.51.100.x`). It contains a brute force that ends in a successful login, a slow password spray, and a normal user who mistypes once (which must **not** alert).

## Example output

> _Run it yourself and paste the real output and a screenshot here._

![output](screenshots/output.png)

## Testing on real attacks

1. Spin up a Linux VM with SSH, and attack it from Kali: `hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://<vm-ip> -t 4`
2. Copy the VM's `/var/log/auth.log` and run the hunter on it.
3. Screenshot both terminals.

_Only attack machines you own._

## How it works

1. **Parse:** a regex pulls the timestamp, result (Failed/Accepted), username and source IP from each `sshd` line.
2. **Group by IP:** a `defaultdict` stores each IP's failure times, the usernames it tried, and any successful logins.
3. **Sliding window:** for each IP, sort the failure times and slide a window across them to find the biggest burst inside `--window` minutes.
4. **Report:** findings sorted by urgency, the top 5 noisiest IPs, optional CSV.

## How I'd explain it in an interview

**Brute force vs password spray?** Brute force tries many passwords against one account, so it's noisy and trips account lockout. A spray tries one or two common passwords against many accounts, slowly, to stay under the lockout threshold. That's why I count distinct usernames per IP, not just failures.

**Why a sliding window and not just a total count?** 50 failures over a month is a user who forgets passwords. 50 in two minutes is an attack. The window measures speed, which is the real signal.

**Why is "success after failures" the most important finding?** It means the attack may have worked. The response is to disable the account, check what that session did, and block the IP.

**How would you cut false positives?** Allowlist known admin and VPN IPs, tune the threshold to the environment's normal noise, and treat the RFC 1918 internal range differently from the internet.

**How does this map to Windows?** The same idea uses Event ID 4625 (failed logon) and 4624 (success). That's the detection in my `detection-lab` repo.

---
_Built with AI assistance; I ran, tested and documented it myself._
