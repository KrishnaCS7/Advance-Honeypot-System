# 🍯 IoT SSH Honeypot — Threat Intelligence Platform

> A Python-based SSH honeypot that simulates a vulnerable IoT device to capture, classify, and visualise real-world cyberattacks in real time.

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.x-lightgrey?style=flat-square&logo=flask)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-orange?style=flat-square)

---

## 📌 What Is This?

This project is an **IoT-oriented SSH honeypot** — a fake vulnerable device intentionally exposed on the network to attract attackers, record everything they do, and generate threat intelligence.

When an attacker connects, they see a realistic SSH login prompt mimicking a Dropbear IoT device. They can enter credentials, get dropped into a fake Linux shell, and run commands — all while the system silently logs every action, scores the threat level, and displays it on a live web dashboard.

Built as an academic portfolio project demonstrating real-world cybersecurity concepts.

---

## ✨ Features

- 🔒 **SSH Simulation** — Realistic IoT device banner (Dropbear SSH), fake login prompts, interactive shell
- 🐚 **Fake Shell Engine** — 25+ commands simulated: `ls`, `cat /etc/passwd`, `wget`, `whoami`, `ps`, `ifconfig` and more
- 🌍 **GeoIP Tracking** — Live country, city, ISP lookup for every attacker IP via ip-api.com
- 🏷️ **Attack Classification** — Automatically classifies sessions into 5 types:
  - `brute_force` — multiple failed logins, no commands
  - `recon` — information gathering commands
  - `malware_download` — wget, curl, chmod, bash -i
  - `command_execution` — general shell activity
  - `unknown` — connected but did nothing
- 📊 **Threat Scoring** — 0–100 risk score per session with full breakdown
- 🤖 **Bot Detection** — Identifies automated scanners via keystroke timing analysis
- 🗺️ **Interactive World Map** — Leaflet.js map showing attacker origins
- 📈 **Live Dashboard** — Flask web UI with real-time stats, attack feed, top offenders
- 💾 **JSON Logging** — Every session saved with full per-command timing details
- 🧵 **Multi-threaded** — Handles 50+ simultaneous attacker sessions
- 🪟 **Windows Compatible** — Runs natively on Windows, no Linux dependencies

---

## 🖥️ Screenshots


```
screenshots/
├── dashboard.png
├── worldmap.png
├── terminal_output.png
└── logs_json.png
```

---

## 🚀 Quick Start

### 1. Clone the Repository
```bash
git clone https://github.com/KrishnaCS7/Advance-Honeypot-System.git
cd iot-honeypot/honeypot_project
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the Honeypot
```bash
python honeypot.py
```

### 4. Open the Dashboard
```
http://127.0.0.1:5000
```

### 5. Test a Session (Windows)
Open PuTTY → Connection type: **Raw** → Host: `127.0.0.1` → Port: `2222`

---

## 📁 Project Structure

```
honeypot_project/
├── honeypot.py              ← Main application (run this)
├── honeypot_logs.json       ← Auto-created session logs (gitignored)
├── templates/
│   ├── dashboard.html       ← Main dashboard page
│   └── map.html             ← World map page
└── static/
    ├── css/
    │   ├── dashboard.css    ← Dashboard styles (Poppins + clean light theme)
    │   └── map.css          ← Map page styles (dark theme)
    └── js/
        ├── dashboard.js     ← Live refresh and rendering logic
        └── map.js           ← Leaflet map markers and popups
```

---

## 🌐 Dashboard Routes

| Route | Description |
|---|---|
| `http://127.0.0.1:5000` | Live dashboard with stats and attack feed |
| `http://127.0.0.1:5000/mapview` | Interactive world map of attacker origins |
| `http://127.0.0.1:5000/stats` | JSON — aggregate statistics |
| `http://127.0.0.1:5000/attacks` | JSON — last 50 attack sessions |
| `http://127.0.0.1:5000/map` | JSON — geo coordinates for mapping |

---

## 📊 Threat Scoring Model

Each session receives a risk score from 0 to 100:

| Factor | Max Points | How Calculated |
|---|---|---|
| Login Attempts | 20 | 7 points per attempt |
| Dangerous Commands | 35 | 12 points per malware keyword |
| Recon Commands | 20 | 4 points per recon keyword |
| Session Duration | 10 | Tiered: >60s=10, >30s=6, >10s=3 |
| Command Volume | 15 | 2 points per command |

**Risk Levels:**
`LOW (0–19)` → `MEDIUM (20–44)` → `HIGH (45–69)` → `CRITICAL (70–100)`

---

## 🛠️ Tech Stack

| Component | Technology |
|---|---|
| Language | Python 3.10+ |
| Web Framework | Flask |
| Network Layer | Python `socket` + `threading` |
| Map Visualisation | Leaflet.js |
| GeoIP | ip-api.com (free, no API key needed) |
| HTTP Client | `requests` |
| Frontend Fonts | Poppins + Fira Code (Google Fonts) |

---

## 🔬 How It Works

```
Attacker connects to port 2222
        ↓
Fake SSH banner sent  (Dropbear IoT style)
        ↓
Credentials captured + bot detection via typing speed
        ↓
Fake Linux shell — every command logged with timestamp
        ↓
Session ends → GeoIP lookup → Attack classified → Threat scored
        ↓
Saved to memory + honeypot_logs.json
        ↓
Flask dashboard updates live every 10 seconds
```

---

## 🔮 Future Improvements

- [ ] Real SSH handshake using `paramiko`
- [ ] Telnet honeypot on port 23
- [ ] MQTT protocol simulation (port 1883)
- [ ] Machine learning attack classifier (scikit-learn)
- [ ] Discord / email alerts on new attacks
- [ ] VirusTotal URL checking for wget/curl commands
- [ ] SQLite database for better querying
- [ ] Multi-node VPS deployment across regions



---

## ⚙️ Configuration

Edit these variables at the top of `honeypot.py`:

```python
HONEYPOT_PORT      = 2222    # Port to listen on (use 22 on VPS)
DASHBOARD_PORT     = 5000    # Flask dashboard port
MAX_LOGIN_ATTEMPTS = 3       # Attempts before fake login succeeds
SESSION_TIMEOUT    = 120     # Seconds before idle session is dropped
```

---

## 🖧 VPS Deployment

To capture real internet attack traffic on a Linux VPS:

```bash
# Change HONEYPOT_PORT = 22 in honeypot.py first
sudo python honeypot.py

# Keep running after you close the terminal
nohup python honeypot.py &

# Or use screen
screen -S honeypot
python honeypot.py
# Press Ctrl+A then D to detach
```

> Real bots will start hitting port 22 within minutes of the VPS going live.

---

## ⚠️ Legal Notice

This tool is intended for **educational and research purposes only**.

- Deploy only on infrastructure you **own** or have **explicit written authorization** to monitor
- Honeypots capture real attacker data — handle responsibly and per local laws
- Do not use to collect data on unauthorized networks

---

## 👤 Author

**Krishna**
- 🎓 B.Tech CSE — Cybersecurity, 3rd Year
- 📜 Certified: eJPT
- 🏆 Practicing on Hack The Box | Working toward CPTS
- 🔗 GitHub: [github.com/KrishnaCS7](https://github.com/KrishnaCS7)

---

## 📜 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.




