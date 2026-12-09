"""Parsers for Linux auth logs (sshd), web server access logs (nginx/Apache combined) and UFW firewall logs.

Each parser turns one raw line into an Event, or returns None for lines it does not understand.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import unquote_plus


@dataclass
class Event:
    source: str          # "auth" | "web" | "fw"
    ts: datetime
    ip: str
    kind: str            # e.g. ssh_fail, ssh_ok, ssh_invalid_user, http, fw_block
    fields: dict = field(default_factory=dict)
    raw: str = ""


SYSLOG_TS = "%Y %b %d %H:%M:%S"
_auth = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s\S+\ssshd\[\d+\]:\s"
    r"(?:(?P<fail>Failed password for (?:invalid user )?(?P<fuser>\S+) from (?P<fip>[\d.a-fA-F:]+))"
    r"|(?P<ok>Accepted (?:password|publickey) for (?P<ouser>\S+) from (?P<oip>[\d.a-fA-F:]+))"
    r"|(?P<inv>Invalid user (?P<iuser>\S+) from (?P<iip>[\d.a-fA-F:]+)))"
)
_web = re.compile(
    r'^(?P<ip>[\d.a-fA-F:]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)
_fw = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s.*\[UFW (?P<action>BLOCK|ALLOW)\].*?SRC=(?P<src>[\d.a-fA-F:]+)"
    r".*?DST=(?P<dst>[\d.a-fA-F:]+).*?PROTO=(?P<proto>\w+)(?:.*?DPT=(?P<dpt>\d+))?"
)


def _syslog_time(s: str, year: int) -> datetime:
    return datetime.strptime(f"{year} {' '.join(s.split())}", SYSLOG_TS)


def parse_auth(line: str, year: int = 2026) -> Event | None:
    m = _auth.match(line)
    if not m:
        return None
    ts = _syslog_time(m["ts"], year)
    if m["fail"]:
        return Event("auth", ts, m["fip"], "ssh_fail", {"user": m["fuser"]}, line)
    if m["ok"]:
        return Event("auth", ts, m["oip"], "ssh_ok", {"user": m["ouser"]}, line)
    return Event("auth", ts, m["iip"], "ssh_invalid_user", {"user": m["iuser"]}, line)


def parse_web(line: str) -> Event | None:
    m = _web.match(line)
    if not m:
        return None
    ts = datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S")
    return Event("web", ts, m["ip"], "http", {
        "method": m["method"],
        "path": m["path"],
        "decoded": unquote_plus(unquote_plus(m["path"])),  # attackers often double-encode
        "status": int(m["status"]),
        "ua": m["ua"] or "",
    }, line)


def parse_fw(line: str, year: int = 2026) -> Event | None:
    m = _fw.search(line)
    if not m or m["action"] != "BLOCK":
        return None
    return Event("fw", _syslog_time(m["ts"], year), m["src"], "fw_block",
                 {"dst": m["dst"], "proto": m["proto"], "dpt": int(m["dpt"]) if m["dpt"] else None}, line)


PARSERS = {"auth": parse_auth, "web": parse_web, "fw": parse_fw}
