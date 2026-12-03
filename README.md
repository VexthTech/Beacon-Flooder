<div align="center">

# 📡 Beacon Flooder - BY VEXTH TECH

### 802.11 beacon spammer with a cinematic pygame front-end

[![Python](https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Pygame](https://img.shields.io/badge/pygame-2.5%2B-green?logo=pygame&logoColor=white)](https://www.pygame.org/)
[![Scapy](https://img.shields.io/badge/scapy-2.5%2B-orange)](https://scapy.net/)
[![Platform](https://img.shields.io/badge/platform-linux-lightgrey?logo=linux&logoColor=white)]()
[![License](https://img.shields.io/badge/license-MIT-yellow)](LICENSE)
[![Status](https://img.shields.io/badge/status-educational-red)]()

*A visual experience for a network concept: flooding the airwaves with forged 802.11 beacons — with style.*

[⚠️ Disclaimer](#-disclaimer--read-before-use) · [Install](#-installation) · [Usage](#-usage) · [Architecture](#-architecture) · [FAQ](#-faq)

</div>

---

## ⚠️ DISCLAIMER — READ BEFORE USE

**Beacon Flooder** is an **educational and research** tool that demonstrates how an attacker could flood the airwaves with forged 802.11 beacon frames (fake SSIDs, random BSSIDs, arbitrary vendor IEs). It was written to understand the 802.11 MAC layer, client scanning behavior, and infrastructure countermeasures.

> **This tool is intended exclusively for educational activities, research, and testing in isolated, authorized environments.**
> Transmitting forged 802.11 beacons on third-party networks is **illegal** in almost every jurisdiction and may constitute a criminal offense.
> **Read this section in full before running any command.**
> The author assumes no liability for misuse.

### Use is permitted ONLY if:

- You **own** the radio infrastructure you are transmitting on, **or**
- You hold **verifiable written authorization** from the network/spectrum owner (e.g., RF-shielded lab, isolated test environment), **or**
- You are operating in a **fully shielded environment** (Faraday cage, anechoic chamber, certified lab) where no transmission can reach third-party networks.

### It is EXPLICITLY FORBIDDEN to:

- Transmit in public spaces, offices, apartment buildings, airports, hospitals, schools, public transport, or any location where unauthorized third-party networks may be present.
- Use the tool to **interfere with**, **degrade**, **denial-of-service**, or **disrupt** others' radio communications.
- Broadcast SSIDs, BSSIDs, or vendor IEs impersonating real networks, brands, carriers, or public entities.
- Use the tool for **Wi-Fi phishing**, **evil twin**, **fraudulent captive portals**, or any activity aimed at harvesting credentials.
- Use the tool in violation of any applicable local, national, or international law.

### Legal references (examples, not exhaustive)

| Country | Statute | Relevance |
|---|---|---|
| 🇮🇹 Italy | Art. 615-ter, 617-sexies c.p.; Electronic Communications Code (D.Lgs. 259/2003) | Unauthorized access to IT systems, unlawful interference, unauthorized spectrum use |
| 🇪🇺 EU | Directive 2013/40/EU (attacks against information systems); RED 2014/53/UE | Attacks against information systems, radio equipment market/use |
| 🇺🇸 USA | 18 U.S.C. § 1030 (CFAA); 47 U.S.C. § 333 (willful interference) | Unauthorized access, willful interference |
| 🇬🇧 UK | Computer Misuse Act 1990; Wireless Telegraphy Act 2006 | Unauthorized access, radio interference |

> The above are **examples** and do not constitute legal advice.
> Always consult a qualified lawyer in your jurisdiction.

### Liability

The author **assumes no liability** for:

- Direct or indirect damages arising from the use or inability to use the tool;
- Service interruptions, data loss, legal consequences, administrative or criminal penalties;
- Misuse by third parties.

The tool is provided **"AS IS"**, without warranty of any kind, express or implied, including (but not limited to) warranties of merchantability, fitness for a particular purpose, and non-infringement.

### Vulnerability disclosure

If you believe this tool could be misused or you have found a security issue in the code, **do not open a public issue**: contact the author privately. Responsible disclosures will be handled with priority.

**By using this software you acknowledge that you have read, understood, and agreed to this disclaimer. If you do not agree, do not use the software.**

---

## ✨ Features

- 🎬 **Cinematic pygame intro**: scrolling boot log, shattering skull, hammer, physics-driven shards, particle reassembly into the title `MADE BY VEXTH TECH`, and final `BEACON FLOODER` box.
- 🧠 **Interactive prompt** `Name of ESSID:` after the animation, with keyboard input (max 32 chars, ENTER to confirm, ESC to quit).
- 📡 **Real 802.11 spam** powered by [Scapy](https://scapy.net/): beacon frames with random/sequential/file-based SSIDs, randomized BSSIDs, RSN IE and custom vendor IE.
- 🎛️ **Multi-channel**: automatic hopping across a channel list (`-c 1,6,11`).
- ⚡ **Fast mode** via `tcpreplay` (`--fast`) for very high rates.
- 🧾 **Real-time log** in pygame: counters, pkt/s, current round, active channel.
- 🛡️ **Automatic restore** of the interface on exit (monitor → managed, or deletion of the created interface).
- 🧪 **Dry-run** to generate and inspect SSIDs without transmitting anything.
- 🧩 **Full CLI** compatible with scripts and automation.
- 🐍 **No exotic dependencies**: just `scapy`, `pygame`, and system tools (`iw`, `ip`, optional `tcpreplay`, optional `airmon-ng`).

---

## 🎥 Flow preview

┌─────────────────────────────────────────────────────────────┐
│ 1. ANIMATED INTRO │
│ boot log → skull → hammer → shards → "MADE BY..." │
│ → "BEACON FLOODER" box │
├─────────────────────────────────────────────────────────────┤
│ 2. PROMPT │
│ Name of ESSID: [____________________] │
├─────────────────────────────────────────────────────────────┤
│ 3. SPAM SCENE │
│ status on the left · log on the right · ESC to stop │
└─────────────────────────────────────────────────────────────┘



---

## 🚀 Installation

### System requirements

| Component | Required | Notes |
|---|---|---|
| Python 3.10+ | ✅ | Tested up to 3.12 |
| `scapy` | ✅ | `pip install scapy` |
| `pygame` | ✅ | `pip install pygame` |
| `iw` | ✅ | `apt install iw` |
| `iproute2` (`ip`) | ✅ | preinstalled on almost every distro |
| `tcpreplay` | ❌ | only needed for `--fast` |
| `airmon-ng` | ❌ | only needed for `--kill` |
| Wi-Fi adapter | ✅ | must support **monitor mode** and **packet injection** |

# ============================================================
# Debian/Ubuntu
# ============================================================
sudo apt update
sudo apt install -y python3 python3-pip iw iproute2 tcpreplay aircrack-ng
pip install --break-system-packages scapy pygame

# ============================================================
# Arch
# ============================================================
sudo pacman -S python python-pip iw iproute2 tcpreplay aircrack-ng
pip install --break-system-packages scapy pygame

# ============================================================
# Fedora
# ============================================================
sudo dnf install -y python3 python3-pip iw iproute tcpreplay aircrack-ng
pip install --break-system-packages scapy pygame

# ============================================================
# Clone the repository
# ============================================================
git clone https://github.com/<your-user>/beacon-flooder.git
cd beacon-flooder
chmod +x beacon_flooder.py

# ============================================================
# Verify monitor mode support
# ============================================================
iw list | grep -A 10 "Supported interface modes"
# must contain "monitor"

# ============================================================
# Basic launch (interactive)
# ============================================================
sudo ./beacon_flooder.py

# ============================================================
# Quick examples
# ============================================================
# 1000 SSIDs with prefix "TIM-" on channel 6, max speed
sudo ./beacon_flooder.py -p "TIM-" -n 1000

# 5000 SSIDs on channels 1, 6, 11 with tcpreplay
sudo ./beacon_flooder.py -p "Home-" -n 5000 -c 1,6,11 --fast

# 800 SSIDs with 1-character suffix
sudo ./beacon_flooder.py -p "Home" -n 800 --suffix-len 1

# SSIDs from file, 3000 hidden beacons (empty SSID)
sudo ./beacon_flooder.py --file ssid.txt -n 3000 --hidden

# Dry-run: print SSIDs without transmitting
./beacon_flooder.py -p test -n 20 --dry-run

# Password carried in vendor IE (and optionally in the SSID)
sudo ./beacon_flooder.py -p "FreeWiFi" -P "supersecret" --ssid-pass -n 500

# Explicit interface, 2 full rounds, then stop
sudo ./beacon_flooder.py -i wlan0mon -p "Test" -n 200 -r 2

# Fixed duration of 30 seconds
sudo ./beacon_flooder.py -p "Test" -n 500 -d 30

# ============================================================
# Dry-run (no packets sent)
# ============================================================
./beacon_flooder.py -p "Test" -n 50 --dry-run

# ============================================================
# Interface check
# ============================================================
iw dev
iw dev wlan0 info

# ============================================================
# Monitor mode check
# ============================================================
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
iw dev wlan0 info   # must say "type monitor"

# ============================================================
# Capture generated traffic (second terminal)
# ============================================================
sudo tcpdump -i wlan0mon -e -s 256 type mgt subtype beacon
