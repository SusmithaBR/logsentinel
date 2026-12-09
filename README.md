# LogSentinel — Log-Based Intrusion Detection (Python)

LogSentinel reads Linux SSH auth logs, nginx/Apache access logs and UFW firewall logs, correlates
events in a sliding time window, and raises alerts mapped to **MITRE ATT&CK** techniques — the kind
of first-pass triage a SOC analyst does by hand. Pure Python standard library, no dependencies.

```
$ python -m logsentinel --auth auth.log --web access.log --fw ufw.log
SEVERITY  RULE                         ATT&CK     SOURCE IP        COUNT  DETAIL
CRITICAL  command_injection            T1059      103.21.244.9         1  command injection pattern in request
CRITICAL  ssh_login_after_brute_force  T1078      185.220.101.4       12  successful login as 'root' after 12 failures
HIGH      sql_injection                T1190      103.21.244.9         2  ...; at least one request succeeded (2xx/3xx)
HIGH      ssh_brute_force              T1110.001  185.220.101.4        5  5 failed SSH logins within 60s
MEDIUM    port_scan                    T1046      194.26.29.120       15  15 distinct ports probed within 60s
...
```

## Detections

| Rule | Log | Logic | ATT&CK | Severity |
|---|---|---|---|---|
| ssh_brute_force | auth | ≥5 failed passwords from one IP within 60 s | T1110.001 Password Guessing | high |
| ssh_login_after_brute_force | auth | successful login from an IP that already failed ≥5 times | T1078 Valid Accounts | critical |
| ssh_user_enumeration | auth | ≥4 different usernames tried from one IP | T1110.003 Password Spraying | medium |
| sql_injection | web | `UNION SELECT`, `' OR '1'='1`, `SLEEP()`, `information_schema`, … | T1190 Exploit Public-Facing App | high |
| xss | web | `<script`, `javascript:`, `onerror=` … | T1190 | medium |
| path_traversal | web | `../`, `/etc/passwd`, `win.ini` (after double URL-decoding) | T1190 | high |
| command_injection | web | `;cat`, `|id`, `` `whoami` ``, `$(curl` … | T1059 Command Interpreter | critical |
| scanner_user_agent | web | sqlmap, nikto, nmap, gobuster, nuclei … | T1595.002 Vulnerability Scanning | low |
| directory_bruteforce | web | ≥20 HTTP 404s from one IP within 60 s | T1595.003 Wordlist Scanning | medium |
| port_scan | firewall | ≥15 distinct blocked destination ports from one IP within 60 s | T1046 Network Service Discovery | medium |

Web alerts note when an attack request got a 2xx/3xx response, because that is the one to look at first.

## Usage

```bash
python -m logsentinel --auth /var/log/auth.log --web /var/log/nginx/access.log --fw /var/log/ufw.log
python -m logsentinel --web access.log --format json            # for a SIEM / script
python -m logsentinel --auth auth.log --min-severity high
python -m logsentinel --auth auth.log --blocklist block.sh       # suggested `ufw deny` rules (never applied automatically)
python -m logsentinel ... --window 120                            # correlation window in seconds
```
Exit code is 2 when any high or critical alert is found, so it can run from cron or a CI job.

## Testing

```bash
python tests/make_samples.py tests/samples     # generates logs with 10 planted attacks + benign traffic
pytest -q --cov=logsentinel                    # 9 tests, 98% coverage
```
The tests check that **every planted attack is detected and benign traffic raises nothing**,
including traps such as a user mistyping a password twice and a search for "union station select menu".

Throughput: about 80,000 log lines per second on a 2-vCPU VM (1,000,000-line access log).

## Ideas to extend
GeoIP enrichment, AbuseIPDB reputation lookups, Windows Event Log (4625 failed logons), sending
alerts to Slack or a SIEM, tail mode for live logs.
