"""
USAGE:
    python honeypot.py

DASHBOARD:
    http://127.0.0.1:5000           → Main dashboard
    http://127.0.0.1:5000/mapview   → World map
    http://127.0.0.1:5000/stats     → JSON stats
    http://127.0.0.1:5000/attacks   → JSON attack logs
    http://127.0.0.1:5000/map       → JSON geo data

"""

import socket
import threading
import json
import os
import time
import datetime
import random
import logging
import sys
from collections import defaultdict

import requests
from flask import Flask, jsonify, render_template

HONEYPOT_HOST      = "0.0.0.0"
HONEYPOT_PORT      = 2222
DASHBOARD_PORT     = 5000
LOG_FILE           = "honeypot_logs.json"
MAX_LOGIN_ATTEMPTS = 3
SESSION_TIMEOUT    = 120


attack_logs = []
logs_lock   = threading.Lock()
ip_counter  = defaultdict(int)

# LOGGING SETUP

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger("honeypot")

# FAKE SHELL DATA

FAKE_HOSTNAME = "iot-gateway-01"
FAKE_USER     = "root"

FAKE_FS = {
    "/root": ["Desktop", ".bash_history", ".ssh", "backup.tar.gz", "deploy.sh"],
    "/etc":  ["passwd", "shadow", "hosts", "crontab", "ssh"],
    "/var":  ["log", "www", "mail"],
    "/tmp":  [],
}

FAKE_PASSWD = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
ubuntu:x:1000:1000:ubuntu:/home/ubuntu:/bin/bash
postgres:x:109:117:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash"""

FAKE_SHADOW = """\
root:$6$rBXPs3Y8$9wDj7a/pDQZ7J3u2r4Xs8Ov9P1vKqA3mZlT6NpHwBc:18823:0:99999:7:::
ubuntu:$6$XyzAbc12$KpLmNqRsTuVwXy8ZaBcDeF9GhIjKl0:18823:0:99999:7:::"""

FAKE_IFCONFIG = """\
eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255
        ether 08:00:27:8d:c0:4d  txqueuelen 1000  (Ethernet)

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0"""

FAKE_PS = """\
  PID TTY          TIME CMD
    1 ?        00:00:02 systemd
  421 ?        00:00:00 sshd
  892 ?        00:00:01 apache2
 1847 pts/0    00:00:00 bash"""

FAKE_NETSTAT = """\
Proto Recv-Q Send-Q Local Address     Foreign Address   State
tcp        0      0 0.0.0.0:22        0.0.0.0:*         LISTEN
tcp        0      0 0.0.0.0:80        0.0.0.0:*         LISTEN
tcp        0      0 127.0.0.1:5432    0.0.0.0:*         LISTEN"""

FAKE_UNAME = "Linux iot-gateway-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux"

FAKE_HISTORY = """\
    1  apt-get update
    2  cat /etc/passwd
    3  wget http://dl.example.com/update.sh
    4  chmod +x update.sh && ./update.sh
    5  history"""

MALWARE_KEYWORDS = [
    "wget", "curl", "chmod", "python -c", "perl -e", "bash -i",
    "nc ", "netcat", "ncat", "/dev/tcp", "base64", "eval(",
    "exec(", "system(", ".sh", "download", "backdoor",
]

RECON_KEYWORDS = [
    "cat /etc/passwd", "cat /etc/shadow", "whoami", "id", "uname",
    "ifconfig", "ip a", "netstat", "ps aux", "ls /", "ls /etc",
    "find /", "history", "env", "printenv",
]

KNOWN_COMMANDS = {
    "pwd", "cd", "ls", "whoami", "id", "hostname", "uname", "ifconfig",
    "ip", "netstat", "ps", "cat", "history", "wget", "curl", "chmod",
    "env", "printenv", "exit", "logout", "clear", "echo", "rm", "find",
    "sudo", "su", "apt", "apt-get", "service", "systemctl", "crontab",
}

# THREAT SCORING

def calculate_threat_score(commands: list, login_attempts: int, session_duration: float) -> dict:
    """
    Score 0-100 based on:
    - Login attempts   (max 20)
    - Dangerous cmds   (max 35)
    - Recon cmds       (max 20)
    - Session duration (max 10)
    - Command volume   (max 15)
    """
    score     = 0
    breakdown = {}
    all_cmds  = " ".join(commands).lower()

    login_score = min(login_attempts * 7, 20)
    score += login_score
    breakdown["login_attempts"] = login_score

    malware_hits  = sum(1 for kw in MALWARE_KEYWORDS if kw in all_cmds)
    malware_score = min(malware_hits * 12, 35)
    score += malware_score
    breakdown["dangerous_commands"] = malware_score

    recon_hits  = sum(1 for kw in RECON_KEYWORDS if kw in all_cmds)
    recon_score = min(recon_hits * 4, 20)
    score += recon_score
    breakdown["recon_commands"] = recon_score

    if session_duration > 60:   dur_score = 10
    elif session_duration > 30: dur_score = 6
    elif session_duration > 10: dur_score = 3
    else:                       dur_score = 0
    score += dur_score
    breakdown["session_duration"] = dur_score

    cmd_score = min(len(commands) * 2, 15)
    score += cmd_score
    breakdown["command_volume"] = cmd_score

    score = min(score, 100)
    if score >= 70:   level = "CRITICAL"
    elif score >= 45: level = "HIGH"
    elif score >= 20: level = "MEDIUM"
    else:             level = "LOW"

    return {"score": score, "level": level, "breakdown": breakdown}


# ATTACK CLASSIFICATION

def classify_attack(commands: list, login_attempts: int) -> str:
    if login_attempts >= MAX_LOGIN_ATTEMPTS and not commands:
        return "brute_force"
    all_cmds = " ".join(commands).lower()
    for kw in MALWARE_KEYWORDS:
        if kw in all_cmds:
            return "malware_download"
    recon_hits = sum(1 for kw in RECON_KEYWORDS if kw in all_cmds)
    if recon_hits >= 2:
        return "recon"
    if commands:
        return "command_execution"
    if login_attempts > 0:
        return "brute_force"
    return "unknown"


# GEOIP LOOKUP

_geo_cache: dict = {}

def geoip_lookup(ip: str) -> dict:
    if ip in _geo_cache:
        return _geo_cache[ip]
    if ip.startswith(("127.", "10.", "192.168.", "172.")):
        result = {"country": "Local", "countryCode": "LO", "city": "Localhost",
                  "region": "", "lat": 0.0, "lon": 0.0, "isp": "Private Network", "status": "local"}
        _geo_cache[ip] = result
        return result
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,city,lat,lon,isp",
            timeout=5
        )
        data = resp.json()
        if data.get("status") == "success":
            result = {
                "country":     data.get("country", ""),
                "countryCode": data.get("countryCode", ""),
                "city":        data.get("city", ""),
                "region":      data.get("region", ""),
                "lat":         data.get("lat", 0.0),
                "lon":         data.get("lon", 0.0),
                "isp":         data.get("isp", ""),
                "status":      "success"
            }
        else:
            result = {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0, "isp": "", "status": "failed"}
    except Exception:
        result = {"country": "Unknown", "city": "Unknown", "lat": 0.0, "lon": 0.0, "isp": "", "status": "error"}
    _geo_cache[ip] = result
    return result


# LOG STORAGE

def save_attack(event: dict):
    with logs_lock:
        attack_logs.append(event)
        ip_counter[event["ip"]] += 1
    try:
        with logs_lock:
            with open(LOG_FILE, "w", encoding="utf-8") as f:
                json.dump(attack_logs, f, indent=2, default=str)
    except Exception as e:
        log.warning(f"Failed to write log: {e}")


def load_existing_logs():
    global attack_logs
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    attack_logs = data
                    for ev in attack_logs:
                        ip_counter[ev["ip"]] += 1
                    log.info(f"Loaded {len(attack_logs)} existing log entries")
        except Exception as e:
            log.warning(f"Could not load existing logs: {e}")




def get_fake_response(command: str, cwd: str) -> tuple:
    """Returns (output, new_cwd, success)."""
    cmd   = command.strip()
    parts = cmd.split()
    if not parts:
        return "", cwd, True

    base_cmd = parts[0]
    success  = base_cmd in KNOWN_COMMANDS

    if base_cmd == "pwd":        return cwd + "\r\n", cwd, True
    if base_cmd == "cd":
        if len(parts) < 2 or parts[1] == "~": return "", "/root", True
        nd = parts[1]
        return "", nd if nd.startswith("/") else cwd.rstrip("/") + "/" + nd, True
    if base_cmd == "ls":
        target = cwd
        if len(parts) > 1 and parts[-1].startswith("/"): target = parts[-1]
        files = FAKE_FS.get(target, ["file1.txt", "file2.log", "config.yaml"])
        opts  = parts[1] if len(parts) > 1 else ""
        if "-l" in opts or "-la" in opts:
            lines = ["total 48"] + [f"drwxr-xr-x 2 root root {random.randint(1000,99999):6d} Jan 15 10:23 {f}" for f in files]
            return "\r\n".join(lines) + "\r\n", cwd, True
        return "  ".join(files) + "\r\n", cwd, True

    if base_cmd == "whoami":   return FAKE_USER + "\r\n", cwd, True
    if base_cmd == "id":       return "uid=0(root) gid=0(root) groups=0(root)\r\n", cwd, True
    if base_cmd == "hostname": return FAKE_HOSTNAME + "\r\n", cwd, True
    if base_cmd == "uname":    return FAKE_UNAME + "\r\n", cwd, True
    if base_cmd in ("ifconfig", "ip"):  return FAKE_IFCONFIG + "\r\n", cwd, True
    if base_cmd == "netstat":           return FAKE_NETSTAT  + "\r\n", cwd, True
    if base_cmd == "ps":                return FAKE_PS       + "\r\n", cwd, True

    if base_cmd == "cat":
        if len(parts) < 2: return "", cwd, True
        t = parts[1]
        if "passwd"  in t: return FAKE_PASSWD  + "\r\n", cwd, True
        if "shadow"  in t: return FAKE_SHADOW  + "\r\n", cwd, True
        if "hosts"   in t: return "127.0.0.1   localhost\n10.0.2.1    gateway\r\n", cwd, True
        if "history" in t or ".bash_history" in t: return FAKE_HISTORY + "\r\n", cwd, True
        return f"cat: {t}: Permission denied\r\n", cwd, True

    if base_cmd == "history": return FAKE_HISTORY + "\r\n", cwd, True
    if base_cmd in ("wget", "curl"):
        url = parts[1] if len(parts) > 1 else "http://unknown"
        return (f"--2024-01-15 10:23:44--  {url}\nConnecting... 200 OK\n"
                f"100%[===========>] 4,821 in 0.01s\r\n"), cwd, True
    if base_cmd == "chmod": return "", cwd, True
    if base_cmd in ("python","python3","perl","ruby"): return "", cwd, True
    if base_cmd in ("bash","sh"): return "", cwd, True
    if base_cmd in ("nc","netcat"): time.sleep(1); return "", cwd, True
    if base_cmd in ("env","printenv"):
        return "PATH=/usr/local/sbin:/usr/bin:/bin\r\nHOME=/root\r\nUSER=root\r\n", cwd, True
    if base_cmd in ("exit","logout"): return "__EXIT__", cwd, True
    if base_cmd == "clear":  return "\033[H\033[2J", cwd, True
    if base_cmd == "echo":   return " ".join(parts[1:]) + "\r\n", cwd, True
    if base_cmd in ("rm","rmdir"): return "", cwd, True
    if base_cmd == "find":   return "/root\n/root/.ssh\n/root/.ssh/authorized_keys\r\n", cwd, True
    if base_cmd in ("sudo","su"): return "[sudo] password for root: \r\n", cwd, True
    if base_cmd in ("apt","apt-get","yum"):
        return "Reading package lists... Done\nBuilding dependency tree\r\n", cwd, True
    if base_cmd in ("service","systemctl"): return "", cwd, True
    if base_cmd == "crontab": return "no crontab for root\r\n", cwd, True

    return f"-bash: {base_cmd}: command not found\r\n", cwd, False



SSH_BANNER = "SSH-2.0-OpenSSH_7.4 Dropbear\r\n"

def send(sock, data: str):
    try:
        sock.sendall(data.encode("utf-8", errors="replace"))
    except Exception:
        pass


def recv_line(sock, timeout: int = SESSION_TIMEOUT) -> str:
    sock.settimeout(timeout)
    buf = b""
    try:
        while True:
            ch = sock.recv(1)
            if not ch: break
            if ch in (b"\r", b"\n"):
                if buf: break
            elif ch in (b"\x7f", b"\x08"):
                buf = buf[:-1]
            elif ch == b"\x03":
                return "__CTRL_C__"
            else:
                buf += ch
    except socket.timeout:
        return "__TIMEOUT__"
    except Exception:
        return ""
    return buf.decode("utf-8", errors="replace").strip()


def handle_session(conn, addr):
    ip, port       = addr
    session_start  = datetime.datetime.utcnow()
    login_attempts = []
    detailed_cmds  = []
    authenticated  = False
    cwd            = "/root"

    log.info(f"[+] Connection from {ip}:{port}")

    try:
        send(conn, SSH_BANNER)
        try:
            conn.settimeout(10)
            conn.recv(256)
        except Exception:
            pass

        for attempt in range(1, MAX_LOGIN_ATTEMPTS + 2):
            send(conn, f"{FAKE_HOSTNAME} login: ")
            t0       = time.time()
            username = recv_line(conn, timeout=30)
            if not username or username in ("__TIMEOUT__", "__CTRL_C__"): break

            send(conn, "Password: ")
            password     = recv_line(conn, timeout=30)
            typing_delay = round(time.time() - t0, 3)
            if not password or password in ("__TIMEOUT__", "__CTRL_C__"): break

            login_attempts.append({
                "username":     username,
                "password":     password,
                "attempt":      attempt,
                "typing_speed": typing_delay,
                "timestamp":    datetime.datetime.utcnow().isoformat() + "Z"
            })
            log.info(f"  [{ip}] Login #{attempt}: {username!r}/{password!r}")

            if attempt < MAX_LOGIN_ATTEMPTS:
                time.sleep(random.uniform(0.8, 1.5))
                send(conn, "\r\nPermission denied, please try again.\r\n")
            else:
                authenticated = True
                break

        if not authenticated:
            _finalize_session(ip, port, session_start, login_attempts, detailed_cmds)
            conn.close()
            return

        send(conn, (
            "\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n"
            " * IoT Gateway Management Console\r\n"
            f"Last login: {_fake_last_login()}\r\n\r\n"
        ))

        while True:
            send(conn, f"{FAKE_USER}@{FAKE_HOSTNAME}:{cwd}# ")
            t0  = time.time()
            cmd = recv_line(conn, timeout=SESSION_TIMEOUT)
            cmd_time = round(time.time() - t0, 3)

            if not cmd or cmd == "__TIMEOUT__": break
            if cmd == "__CTRL_C__":
                send(conn, "\r\n")
                continue

            response, cwd, success = get_fake_response(cmd, cwd)
            detailed_cmds.append({
                "command":       cmd,
                "success":       success,
                "response_time": cmd_time,
                "timestamp":     datetime.datetime.utcnow().isoformat() + "Z"
            })
            log.info(f"  [{ip}] CMD: {cmd!r}")

            if response == "__EXIT__":
                send(conn, "logout\r\n")
                break

            send(conn, response)
            time.sleep(random.uniform(0.05, 0.2))

    except Exception as e:
        log.debug(f"Session error [{ip}]: {e}")
    finally:
        _finalize_session(ip, port, session_start, login_attempts, detailed_cmds)
        try: conn.close()
        except Exception: pass
        log.info(f"[-] Session closed: {ip}:{port}")


def _finalize_session(ip, port, start, logins, detailed_cmds):
    """Build and store final event after session ends."""
    dur    = (datetime.datetime.utcnow() - start).total_seconds()
    cmds   = [d["command"] for d in detailed_cmds]
    geo    = geoip_lookup(ip)
    atype  = classify_attack(cmds, len(logins))
    threat = calculate_threat_score(cmds, len(logins), dur)

    is_bot = False
    if logins:
        avg_speed = sum(a.get("typing_speed", 99) for a in logins) / len(logins)
        is_bot = avg_speed < 0.5

    event = {
        "ip":               ip,
        "port":             port,
        "timestamp":        start.isoformat() + "Z",
        "duration_seconds": round(dur, 2),
        "is_bot":           is_bot,
        "login_attempts":   logins,
        "commands":         cmds,
        "detailed_commands": detailed_cmds,
        "attack_type":      atype,
        "threat":           threat,
        "geo": {
            "country":     geo.get("country", ""),
            "countryCode": geo.get("countryCode", ""),
            "city":        geo.get("city", ""),
            "region":      geo.get("region", ""),
            "lat":         geo.get("lat", 0.0),
            "lon":         geo.get("lon", 0.0),
            "isp":         geo.get("isp", ""),
        }
    }
    save_attack(event)
    _print_attack(event)


def _fake_last_login():
    dt = datetime.datetime.utcnow() - datetime.timedelta(days=random.randint(1, 30))
    return dt.strftime("Sat %b %d %H:%M:%S 2024 from 10.0.2.1")


ATTACK_COLORS = {
    "brute_force": "\033[91m", "recon": "\033[93m",
    "malware_download": "\033[95m", "command_execution": "\033[94m", "unknown": "\033[92m",
}
LEVEL_COLORS = {"CRITICAL": "\033[91m", "HIGH": "\033[95m", "MEDIUM": "\033[93m", "LOW": "\033[92m"}
RESET = "\033[0m"

def _print_attack(event: dict):
    color  = ATTACK_COLORS.get(event["attack_type"], "")
    geo    = event.get("geo", {})
    loc    = f"{geo.get('city','?')}, {geo.get('country','?')}"
    creds  = ", ".join(f"{a['username']}/{a['password']}" for a in event.get("login_attempts", [])) or "none"
    threat = event.get("threat", {})
    lcolor = LEVEL_COLORS.get(threat.get("level", "LOW"), "")
    print(
        f"\n{color}{'━'*62}\n  ATTACK  │  {event['attack_type'].upper().replace('_',' ')}\n{'━'*62}{RESET}\n"
        f"  IP       : {event['ip']}:{event['port']}\n"
        f"  Location : {loc}  [{geo.get('isp','')}]\n"
        f"  Creds    : {creds}\n"
        f"  Commands : {len(event.get('commands', []))}\n"
        f"  Bot?     : {'YES' if event.get('is_bot') else 'no'}\n"
        f"  Threat   : {lcolor}{threat.get('score',0)}/100 [{threat.get('level','?')}]{RESET}\n"
        f"  Time     : {event['timestamp']}\n"
        f"{color}{'━'*62}{RESET}"
    )
    sys.stdout.flush()




def start_honeypot():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((HONEYPOT_HOST, HONEYPOT_PORT))
    except OSError as e:
        log.error(f"Cannot bind to port {HONEYPOT_PORT}: {e}")
        return
    server.listen(50)
    log.info(f"Honeypot listening on {HONEYPOT_HOST}:{HONEYPOT_PORT}")
    while True:
        try:
            conn, addr = server.accept()
            threading.Thread(target=handle_session, args=(conn, addr), daemon=True).start()
        except KeyboardInterrupt:
            break
        except Exception as e:
            log.warning(f"Accept error: {e}")
    server.close()




app = Flask(__name__)
import logging as _logging
_logging.getLogger("werkzeug").setLevel(_logging.ERROR)


@app.route("/")
def dashboard():
    # Renders templates/dashboard.html
    return render_template("dashboard.html")


@app.route("/mapview")
def map_view():
    # Renders templates/map.html
    return render_template("map.html")


@app.route("/stats")
def stats():
    with logs_lock:
        logs_copy = list(attack_logs)

    total      = len(logs_copy)
    unique_ips = len(set(ev["ip"] for ev in logs_copy))
    by_type    = {"brute_force":0,"recon":0,"malware_download":0,"command_execution":0,"unknown":0}
    critical   = 0
    bots       = 0

    for ev in logs_copy:
        atype = ev.get("attack_type", "unknown")
        by_type[atype] = by_type.get(atype, 0) + 1
        if ev.get("threat", {}).get("level") == "CRITICAL": critical += 1
        if ev.get("is_bot"): bots += 1

    return jsonify({
        "total_attacks":    total,
        "unique_ips":       unique_ips,
        "by_type":          by_type,
        "top_ips":          sorted(ip_counter.items(), key=lambda x: x[1], reverse=True)[:20],
        "critical_threats": critical,
        "bots_detected":    bots,
    })


@app.route("/attacks")
def attacks():
    with logs_lock:
        recent = attack_logs[-50:]
    return jsonify({"attacks": recent, "total": len(attack_logs)})


@app.route("/map")
def geo_map():
    with logs_lock:
        logs_copy = list(attack_logs)
    points   = []
    seen_ips = set()
    for ev in logs_copy:
        ip = ev["ip"]
        if ip in seen_ips: continue
        seen_ips.add(ip)
        geo = ev.get("geo", {})
        if geo.get("lat") and geo.get("lon") and geo.get("country") != "Local":
            points.append({
                "ip":      ip,
                "lat":     geo["lat"],
                "lon":     geo["lon"],
                "country": geo.get("country", ""),
                "city":    geo.get("city", ""),
                "isp":     geo.get("isp", ""),
                "type":    ev.get("attack_type", "unknown"),
                "score":   ev.get("threat", {}).get("score", 0),
            })
    return jsonify({"points": points, "count": len(points)})


def start_dashboard():
    app.run(host="127.0.0.1", port=DASHBOARD_PORT, debug=False, use_reloader=False)




def print_banner():
    print("\033[96m")
    print(f"  \033[92m[+]\033[0m Honeypot      → 0.0.0.0:{HONEYPOT_PORT}")
    print(f"  \033[92m[+]\033[0m Dashboard     → http://127.0.0.1:{DASHBOARD_PORT}")
    print(f"  \033[92m[+]\033[0m World Map     → http://127.0.0.1:{DASHBOARD_PORT}/mapview")
    print(f"  \033[92m[+]\033[0m Log file      → {LOG_FILE}")
    print()
    print("  \033[93m[!]\033[0m Test: PuTTY (Raw mode) → 127.0.0.1:2222")
    print("  \033[91m[!]\033[0m Press Ctrl+C to stop.")
    print("─" * 62)


if __name__ == "__main__":
    print_banner()
    load_existing_logs()
    threading.Thread(target=start_dashboard, daemon=True).start()
    log.info(f"Dashboard at http://127.0.0.1:{DASHBOARD_PORT}")
    try:
        start_honeypot()
    except KeyboardInterrupt:
        print("\n\n  \033[91m[!]\033[0m Shutting down. Goodbye.\033[0m\n")
