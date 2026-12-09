"""Detection rules. Each rule maps to a MITRE ATT&CK technique so alerts can be triaged consistently."""
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parsers import Event

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass
class Alert:
    rule: str
    severity: str
    technique: str       # MITRE ATT&CK id
    ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    detail: str
    evidence: list[str] = field(default_factory=list)


@dataclass
class Config:
    window: timedelta = timedelta(seconds=60)
    ssh_fail_threshold: int = 5
    spray_user_threshold: int = 4
    scan_port_threshold: int = 15
    notfound_threshold: int = 20


# Web attack signatures (checked against the URL-decoded request path)
WEB_SIGNATURES = [
    ("sql_injection", "high", "T1190",
     re.compile(r"(\bunion\s+(?:all\s+)?select\b|'\s*or\s+'?\d+'?\s*=\s*'?\d+|\bor\s+1\s*=\s*1\b|--\s*$|;\s*drop\s+table|"
                r"\bsleep\s*\(\d+\)|information_schema)", re.IGNORECASE)),
    ("xss", "medium", "T1190", re.compile(r"(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*svg[^>]*on\w+=)", re.IGNORECASE)),
    ("path_traversal", "high", "T1190", re.compile(r"(\.\./|\.\.\\|/etc/passwd|/proc/self/environ|win\.ini)", re.IGNORECASE)),
    ("command_injection", "critical", "T1059",
     re.compile(r"(;|\||`|\$\()\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b", re.IGNORECASE)),
]
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei)", re.IGNORECASE)


class Detector:
    def __init__(self, cfg: Config | None = None):
        self.cfg = cfg or Config()
        self.alerts: list[Alert] = []
        self._ssh_fail: dict[str, deque] = defaultdict(deque)
        self._ssh_alerted: set[str] = set()
        self._failed_ips: dict[str, int] = defaultdict(int)
        self._spray_users: dict[str, set] = defaultdict(set)
        self._spray_alerted: set[str] = set()
        self._ports: dict[str, deque] = defaultdict(deque)
        self._scan_alerted: set[str] = set()
        self._notfound: dict[str, deque] = defaultdict(deque)
        self._nf_alerted: set[str] = set()
        self._web_seen: dict[tuple, Alert] = {}

    def _slide(self, q: deque, now: datetime):
        while q and now - q[0][0] > self.cfg.window:
            q.popleft()

    def feed(self, e: Event) -> None:
        handler = {"auth": self._auth, "web": self._web, "fw": self._fw}[e.source]
        handler(e)

    # ---------- SSH ----------
    def _auth(self, e: Event):
        if e.kind in ("ssh_fail", "ssh_invalid_user"):
            self._failed_ips[e.ip] += 1
            self._spray_users[e.ip].add(e.fields["user"])
            if len(self._spray_users[e.ip]) >= self.cfg.spray_user_threshold and e.ip not in self._spray_alerted:
                self._spray_alerted.add(e.ip)
                self.alerts.append(Alert("ssh_user_enumeration", "medium", "T1110.003", e.ip, e.ts, e.ts,
                                         len(self._spray_users[e.ip]),
                                         f"tried {len(self._spray_users[e.ip])} different usernames",
                                         sorted(self._spray_users[e.ip])[:10]))
        if e.kind == "ssh_fail":
            q = self._ssh_fail[e.ip]
            q.append((e.ts, e.raw))
            self._slide(q, e.ts)
            if len(q) >= self.cfg.ssh_fail_threshold and e.ip not in self._ssh_alerted:
                self._ssh_alerted.add(e.ip)
                self.alerts.append(Alert("ssh_brute_force", "high", "T1110.001", e.ip, q[0][0], e.ts, len(q),
                                         f"{len(q)} failed SSH logins within {self.cfg.window.seconds}s",
                                         [r for _, r in list(q)[:3]]))
        elif e.kind == "ssh_ok" and self._failed_ips.get(e.ip, 0) >= self.cfg.ssh_fail_threshold:
            self.alerts.append(Alert("ssh_login_after_brute_force", "critical", "T1078", e.ip, e.ts, e.ts,
                                     self._failed_ips[e.ip],
                                     f"successful login as '{e.fields['user']}' after "
                                     f"{self._failed_ips[e.ip]} failures - possible compromised account",
                                     [e.raw]))

    # ---------- web ----------
    def _web(self, e: Event):
        path, ua = e.fields["decoded"], e.fields["ua"]
        for rule, sev, tech, rx in WEB_SIGNATURES:
            if rx.search(path):
                self._web_hit(rule, sev, tech, e, f"{e.fields['method']} {e.fields['path']} -> {e.fields['status']}")
        if SCANNER_UA.search(ua):
            self._web_hit("scanner_user_agent", "low", "T1595.002", e, f"user agent: {ua}")
        if e.fields["status"] == 404:
            q = self._notfound[e.ip]
            q.append((e.ts, e.fields["path"]))
            self._slide(q, e.ts)
            if len(q) >= self.cfg.notfound_threshold and e.ip not in self._nf_alerted:
                self._nf_alerted.add(e.ip)
                self.alerts.append(Alert("directory_bruteforce", "medium", "T1595.003", e.ip, q[0][0], e.ts, len(q),
                                         f"{len(q)} 404 responses within {self.cfg.window.seconds}s",
                                         [p for _, p in list(q)[:5]]))

    def _web_hit(self, rule, sev, tech, e: Event, evidence: str):
        key = (rule, e.ip)  # aggregate repeats from the same IP into one alert
        a = self._web_seen.get(key)
        if a:
            a.count += 1
            a.last_seen = e.ts
            if len(a.evidence) < 5:
                a.evidence.append(evidence)
            if e.fields["status"] < 400 and "succeeded" not in a.detail:
                a.detail += "; at least one request succeeded (2xx/3xx)"
            return
        detail = "known scanner tool" if rule == "scanner_user_agent" else rule.replace("_", " ") + " pattern in request"
        if e.fields["status"] < 400:
            detail += "; at least one request succeeded (2xx/3xx)"
        a = Alert(rule, sev, tech, e.ip, e.ts, e.ts, 1, detail, [evidence])
        self._web_seen[key] = a
        self.alerts.append(a)

    # ---------- firewall ----------
    def _fw(self, e: Event):
        if e.fields["dpt"] is None:
            return
        q = self._ports[e.ip]
        q.append((e.ts, e.fields["dpt"]))
        self._slide(q, e.ts)
        ports = {p for _, p in q}
        if len(ports) >= self.cfg.scan_port_threshold and e.ip not in self._scan_alerted:
            self._scan_alerted.add(e.ip)
            self.alerts.append(Alert("port_scan", "medium", "T1046", e.ip, q[0][0], e.ts, len(ports),
                                     f"{len(ports)} distinct ports probed within {self.cfg.window.seconds}s",
                                     [", ".join(str(p) for p in sorted(ports)[:20])]))

    def sorted_alerts(self) -> list[Alert]:
        return sorted(self.alerts, key=lambda a: (-SEVERITY_ORDER[a.severity], a.first_seen))
