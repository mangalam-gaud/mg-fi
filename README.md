# mg-fi — Automated Wireless Security Auditing Suite

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Ubuntu-blue?style=for-the-badge&logo=linux" />
  <img src="https://img.shields.io/badge/Python-3.8%2B-yellow?style=for-the-badge&logo=python" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />
  <img src="https://img.shields.io/badge/sudo-Required-red?style=for-the-badge" />
</p>

> ⚠️ **Legal Disclaimer:** This tool is intended **solely for authorised penetration testing and educational purposes**. Only use it on networks you own or have explicit written permission to test. Unauthorised use is illegal and unethical. The author assumes no liability for misuse.

---

## ✨ Features

- 🎨 **Premium Rich TUI** — Coloured tables, live progress bars, phase banners
- 🔍 **Smart 60-Second Discovery Scan** — Auto-parses airodump-ng CSV, displays targets in a numbered table
- ⏱️ **Smart Timers** — 15s target selection, 30s wordlist prompt — auto-defaults on timeout
- 🔴 **3-Phase Attack Loop** — Bully → Reaver → Handshake Capture (5 min each, 15 min total per target)
- 🔓 **Live Cracking Progress** — Real-time aircrack-ng output with % done, keys/sec, and countdown
- 🛡️ **Native MAC Randomization** — Uses `ip link` — no macchanger required
- ⚡ **Mid-Attack Ctrl+C Menu** — Pause any attack and choose: Skip / Exit / Continue
- 🧹 **Auto Cleanup** — Always restores NetworkManager on exit, even on crash

---

## 📁 Project Structure

```
mg-fi/
├── main.py                  ← Entry point — run this
├── mg_pass.txt              ← Default password wordlist
├── requirements.txt         ← Python dependencies
├── MANUAL.txt               ← Full offline user manual
│
├── core/
│   ├── utils.py             ← Root check, dependencies, MAC, monitor mode
│   ├── scanner.py           ← airodump-ng scan & CSV parsing
│   └── attack_manager.py   ← Attack loop & aircrack-ng cracking
│
└── ui/
    └── display.py           ← All Rich TUI components
```

---

## ⚙️ Requirements

| Requirement | Detail |
|-------------|--------|
| OS | Kali Linux or Ubuntu 20.04+ |
| Python | 3.8 or higher |
| Privileges | Must run as `sudo` |
| Hardware | Wireless adapter with **monitor mode + packet injection** support |

**Recommended adapter:** Alfa AWUS036ACS (rtl8812au chipset)

---

## 🚀 Installation

### 1. Clone the repository

```bash
git clone https://github.com/mangalam-gaud/mg-fi.git
cd mg-fi
```

### 2. Install system tools

```bash
sudo apt update
sudo apt install aircrack-ng bully reaver hashcat hcxtools -y
```

### 3. Install Python dependency

```bash
pip install rich --break-system-packages
```

### 4. Verify the wordlist exists

```bash
ls mg_pass.txt
```

If missing, create it:

```bash
echo "password123" > mg_pass.txt
```

---

## ▶️ Usage

Always run with `sudo`:

```bash
sudo python3 main.py
```

**That's it.** mg-fi guides you through every step automatically.

---

## 🗺️ How It Works — Full Flow

```
sudo python3 main.py
        │
        ▼
┌─────────────────────┐
│  1. Root Check      │  → Exits if not running as sudo
├─────────────────────┤
│  2. Dependency Scan │  → Shows status table for all required tools
├─────────────────────┤
│  3. Interface Select│  → Auto-detects adapters via `iw dev`
├─────────────────────┤
│  4. MAC Randomize   │  → Native `ip link` — no macchanger needed
├─────────────────────┤
│  5. Monitor Mode    │  → airmon-ng start, auto-detects new iface name
├─────────────────────┤
│  6. 60s Scan        │  → airodump-ng on all channels, Ctrl+C to stop early
├─────────────────────┤
│  7. Select Targets  │  → 15s timer: type "1 3" or "all" or wait
├─────────────────────┤
│  8. Attack Loop     │  For each target (15 min total):
│    Phase 1: Bully   │    → WPS brute-force (5 min)
│    Phase 2: Reaver  │    → WPS Pixie Dust (5 min)
│    Phase 3: Capture │    → Deauth + handshake capture (5 min)
├─────────────────────┤
│  9. Crack Handshake │  → aircrack-ng with live progress bar
├─────────────────────┤
│ 10. Auto Cleanup    │  → airmon-ng stop + NetworkManager restart
└─────────────────────┘
```

---

## ⌨️ Controls During a Session

| Key | Effect |
|-----|--------|
| `Ctrl+C` during scan | Stops scan early, proceeds to target selection |
| `Ctrl+C` during attack | Shows pause menu |
| `s` in pause menu | Skip current target |
| `e` in pause menu | Exit tool & run cleanup |
| `c` in pause menu | Continue current attack phase |

---

## 📂 Output Files

### `logs/cracked.json`
Successful cracks are saved here automatically:

```json
[
  {
    "BSSID": "AA:BB:CC:DD:EE:FF",
    "ESSID": "HomeNetwork",
    "PSK": "mypassword123",
    "Method": "Aircrack-ng (Dictionary)",
    "Timestamp": "2026-03-20T09:15:00.000000"
  }
]
```

### `captures/<ESSID>_<BSSID>_<Timestamp>/`
WPA handshake `.cap` files are stored here for each target.
These can be used later with hashcat for GPU-accelerated cracking.

---

## 📖 Wordlist Guide

| Wordlist | Location | Notes |
|----------|----------|-------|
| `mg_pass.txt` | Built-in | ~80 common passwords, fast but low coverage |
| rockyou.txt | `/usr/share/wordlists/rockyou.txt.gz` | 14M passwords, decompress first |
| SecLists | `/usr/share/seclists/Passwords/` | `sudo apt install seclists` |

When prompted:
```
Enter custom wordlist path (Default: mg_pass.txt) [30s]:
```
Type the full path to your wordlist, or wait 30 seconds to use the default.

---

## 🛠️ Troubleshooting

| Problem | Fix |
|---------|-----|
| `must be run with sudo` | Use `sudo python3 main.py` |
| `No wireless interfaces found` | Plug in a supported USB adapter, check with `iw dev` |
| Scan finds nothing | Stop NetworkManager: `sudo systemctl stop NetworkManager` |
| No handshake captured | No active clients on target, or move closer |
| Internet lost after use | Run: `sudo airmon-ng stop wlan0mon && sudo systemctl restart NetworkManager` |
| `bully: command not found` | Run: `sudo apt install bully` |

---

## 📋 For More Help

Read the full offline manual included in the project:

```bash
cat MANUAL.txt
```

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

```
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
USE ONLY ON NETWORKS YOU OWN OR HAVE EXPLICIT PERMISSION TO TEST.
```

---

<p align="center">Built with ❤️ by MG &nbsp;|&nbsp; mg-fi v1.0.0</p>
