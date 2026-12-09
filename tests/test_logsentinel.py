import json
import subprocess
import sys
from pathlib import Path

import pytest

from logsentinel.__main__ import main
from logsentinel.detectors import Detector
from logsentinel.parsers import parse_auth, parse_fw, parse_web

SAMPLES = Path(__file__).parent / "samples"


@pytest.fixture(scope="module", autouse=True)
def samples():
    subprocess.run([sys.executable, str(Path(__file__).parent / "make_samples.py"), str(SAMPLES)], check=True)


def run_json(capsys, *extra):
    code = main(["--auth", str(SAMPLES / "auth.log"), "--web", str(SAMPLES / "access.log"),
                 "--fw", str(SAMPLES / "ufw.log"), "--format", "json", *extra])
    return code, json.loads(capsys.readouterr().out)


# ---------- parsers ----------
def test_parse_auth_variants():
    e = parse_auth("Nov  3 09:00:01 web01 sshd[1]: Failed password for invalid user oracle from 1.2.3.4 port 22 ssh2")
    assert e.kind == "ssh_fail" and e.ip == "1.2.3.4" and e.fields["user"] == "oracle"
    e = parse_auth("Nov 13 09:00:01 web01 sshd[1]: Accepted publickey for deploy from 10.0.0.2 port 22 ssh2")
    assert e.kind == "ssh_ok" and e.ts.day == 13
    assert parse_auth("Nov  3 09:00:01 web01 CRON[5]: session opened") is None


def test_parse_web_double_decodes():
    line = ('1.2.3.4 - - [03/Nov/2026:10:00:00 +0530] "GET /f?x=%252e%252e%252fetc HTTP/1.1" 403 10 "-" "curl/8"')
    e = parse_web(line)
    assert e.fields["decoded"] == "/f?x=../etc" and e.fields["status"] == 403 and e.fields["ua"] == "curl/8"
    assert parse_web("garbage") is None


def test_parse_fw_only_blocks():
    blk = "Nov  3 09:00:01 h kernel: [UFW BLOCK] IN=eth0 SRC=5.6.7.8 DST=10.0.0.5 PROTO=TCP SPT=1 DPT=22 SYN"
    assert parse_fw(blk).fields["dpt"] == 22
    assert parse_fw(blk.replace("BLOCK", "ALLOW")) is None


# ---------- detections on the labelled sample ----------
EXPECTED = {
    ("ssh_brute_force", "185.220.101.4"),
    ("ssh_login_after_brute_force", "185.220.101.4"),
    ("ssh_user_enumeration", "45.155.205.233"),
    ("sql_injection", "103.21.244.9"),
    ("xss", "103.21.244.9"),
    ("path_traversal", "103.21.244.9"),
    ("command_injection", "103.21.244.9"),
    ("scanner_user_agent", "103.21.244.9"),
    ("scanner_user_agent", "91.92.240.11"),
    ("directory_bruteforce", "91.92.240.11"),
    ("port_scan", "194.26.29.120"),
}


def test_all_planted_attacks_detected_and_nothing_else(capsys):
    code, out = run_json(capsys)
    found = {(a["rule"], a["ip"]) for a in out["alerts"]}
    assert found == EXPECTED            # every attack found, no false positives on benign traffic
    assert code == 2                    # high/critical present -> non-zero exit
    assert out["stats"]["unparsed"] == 1


def test_benign_mistyped_password_does_not_alert(capsys):
    _, out = run_json(capsys)
    assert not [a for a in out["alerts"] if a["ip"] == "10.0.0.7"]


def test_compromise_is_critical_and_sorted_first(capsys):
    _, out = run_json(capsys)
    assert out["alerts"][0]["severity"] == "critical"
    comp = next(a for a in out["alerts"] if a["rule"] == "ssh_login_after_brute_force")
    assert comp["technique"] == "T1078" and "root" in comp["detail"]


def test_min_severity_filter_and_blocklist(capsys, tmp_path):
    bl = tmp_path / "block.txt"
    _, out = run_json(capsys, "--min-severity", "high", "--blocklist", str(bl))
    assert {a["severity"] for a in out["alerts"]} <= {"high", "critical"}
    rules = bl.read_text().splitlines()[1:]
    assert rules == ["sudo ufw deny from 103.21.244.9", "sudo ufw deny from 185.220.101.4"]


def test_window_respected():
    # 5 failures spread over 5 minutes must not count as brute force in a 60 s window
    det = Detector()
    for i in range(5):
        det.feed(parse_auth(f"Nov  3 09:{i:02d}:00 h sshd[1]: Failed password for root from 9.9.9.9 port 1 ssh2"))
    assert not [a for a in det.alerts if a.rule == "ssh_brute_force"]


def test_clean_logs_exit_zero(tmp_path, capsys):
    p = tmp_path / "a.log"
    p.write_text("Nov  3 09:00:01 web01 sshd[1]: Accepted publickey for deploy from 10.0.0.2 port 22 ssh2\n")
    assert main(["--auth", str(p)]) == 0
    assert "0 alert(s)" in capsys.readouterr().out
