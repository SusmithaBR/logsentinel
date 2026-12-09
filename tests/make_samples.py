"""Generates sample logs with known attacks mixed into normal traffic.

  python tests/make_samples.py OUTDIR            -> small labelled sample (used by the tests)
  python tests/make_samples.py OUTDIR --bench N  -> N lines of mostly-benign web traffic for speed tests
"""
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

BASE = datetime(2026, 11, 3, 9, 0, 0)
rnd = random.Random(42)


def sys_ts(t):
    return t.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if t.day < 10 else t.strftime("%b %d %H:%M:%S")


def web_ts(t):
    return t.strftime("%d/%b/%Y:%H:%M:%S +0530")


def auth_log():
    L = []
    t = BASE
    # normal admin logins
    for i in range(20):
        t += timedelta(seconds=rnd.randint(30, 300))
        L.append(f"{sys_ts(t)} web01 sshd[{1000+i}]: Accepted publickey for deploy from 10.0.0.{rnd.randint(2, 20)} port 5{i:04d} ssh2")
    # a user mistypes their password twice, then succeeds (must NOT alert)
    for k in range(2):
        t += timedelta(seconds=5)
        L.append(f"{sys_ts(t)} web01 sshd[2001]: Failed password for ravi from 10.0.0.7 port 51000 ssh2")
    L.append(f"{sys_ts(t + timedelta(seconds=5))} web01 sshd[2001]: Accepted password for ravi from 10.0.0.7 port 51000 ssh2")
    # brute force from 185.220.101.4: 12 failures in ~30 s, then a successful login (compromise)
    t = BASE + timedelta(hours=2)
    for k in range(12):
        t += timedelta(seconds=rnd.randint(1, 3))
        L.append(f"{sys_ts(t)} web01 sshd[3001]: Failed password for root from 185.220.101.4 port {40000+k} ssh2")
    L.append(f"{sys_ts(t + timedelta(seconds=4))} web01 sshd[3002]: Accepted password for root from 185.220.101.4 port 40100 ssh2")
    # username enumeration from 45.155.205.233, slow (below brute-force rate)
    t = BASE + timedelta(hours=3)
    for u in ["admin", "test", "oracle", "ubuntu", "postgres", "git"]:
        t += timedelta(seconds=40)
        L.append(f"{sys_ts(t)} web01 sshd[4001]: Invalid user {u} from 45.155.205.233 port 6000{len(L)%10}")
    L.append("this line is junk and must be counted as unparsed")
    return L


def web_line(ip, t, method, path, status, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"):
    return f'{ip} - - [{web_ts(t)}] "{method} {path} HTTP/1.1" {status} {rnd.randint(200, 9000)} "-" "{ua}"'


BENIGN_PATHS = ["/", "/products", "/products?id=42", "/cart", "/search?q=red+shoes", "/login", "/static/app.js",
                "/api/orders?page=2", "/blog/how-to-choose-a-laptop", "/search?q=union+station+select+menu"]


def access_log():
    L = []
    t = BASE
    for _ in range(400):
        t += timedelta(seconds=rnd.randint(1, 9))
        L.append(web_line(f"49.37.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}", t, "GET", rnd.choice(BENIGN_PATHS),
                          rnd.choice([200, 200, 200, 304, 404])))
    a = "103.21.244.9"
    t = BASE + timedelta(hours=1)
    attacks = [
        ("GET", "/products?id=1%27%20OR%20%271%27=%271", 200),
        ("GET", "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--", 500),
        ("GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 200),
        ("GET", "/download?file=../../../../etc/passwd", 403),
        ("GET", "/download?file=%252e%252e%252f%252e%252e%252fetc%252fpasswd", 403),
        ("GET", "/ping?host=127.0.0.1;cat%20/etc/shadow", 500),
    ]
    for m, p, s in attacks:
        t += timedelta(seconds=2)
        L.append(web_line(a, t, m, p, s, ua="sqlmap/1.8.4#stable (https://sqlmap.org)"))
    # directory brute force: 30 x 404 in 30 s from 91.92.240.11
    t = BASE + timedelta(hours=1, minutes=30)
    for w in range(30):
        t += timedelta(seconds=1)
        L.append(web_line("91.92.240.11", t, "GET", f"/{rnd.choice(['admin', 'backup', 'wp-admin', '.git', 'old'])}{w}",
                          404, ua="gobuster/3.6"))
    return L


def ufw_log():
    L = []
    t = BASE
    for _ in range(30):  # background noise: a few blocked packets on common ports
        t += timedelta(seconds=rnd.randint(20, 120))
        src = f"77.83.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}"
        L.append(f"{sys_ts(t)} web01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC={src} DST=10.0.0.5 PROTO=TCP "
                 f"SPT={rnd.randint(1024, 65535)} DPT={rnd.choice([23, 3389, 445])} SYN")
    t = BASE + timedelta(hours=4)
    for port in rnd.sample(range(1, 1024), 40):  # port scan from 194.26.29.120
        t += timedelta(milliseconds=500)
        L.append(f"{sys_ts(t)} web01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=194.26.29.120 DST=10.0.0.5 "
                 f"PROTO=TCP SPT=54321 DPT={port} SYN")
    return L


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    if len(sys.argv) > 3 and sys.argv[2] == "--bench":
        n, t = int(sys.argv[3]), BASE
        with open(out / "bench_access.log", "w") as fh:
            for i in range(n):
                t += timedelta(milliseconds=50)
                fh.write(web_line(f"49.37.{i % 250}.{i % 254 + 1}", t, "GET", rnd.choice(BENIGN_PATHS), 200) + "\n")
        return
    (out / "auth.log").write_text("\n".join(auth_log()) + "\n")
    (out / "access.log").write_text("\n".join(access_log()) + "\n")
    (out / "ufw.log").write_text("\n".join(ufw_log()) + "\n")


if __name__ == "__main__":
    main()
