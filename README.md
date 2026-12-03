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

### Debian/Ubuntu

```bash
sudo apt update
sudo apt install -y python3 python3-pip iw iproute2 tcpreplay aircrack-ng
pip install --break-system-packages scapy pygame



Arch
bash

sudo pacman -S python python-pip iw iproute2 tcpreplay aircrack-ng
pip install --break-system-packages scapy pygame

Fedora
bash

sudo dnf install -y python3 python3-pip iw iproute tcpreplay aircrack-ng
pip install --break-system-packages scapy pygame

Clone the repository
bash

git clone https://github.com/<your-user>/beacon-flooder.git
cd beacon-flooder
chmod +x beacon_flooder.py

Verify monitor mode support
bash

iw list | grep -A 10 "Supported interface modes"
# must contain "monitor"

    💡 Recommended adapters (authorized testing only): Alfa AWUS036ACH, Alfa AWUS036NHA, TP-Link TL-WN722N v1, Panda PAU09. Many cheap Realtek/MediaTek chipsets do not support injection.

🎮 Usage
Basic launch (interactive)
bash

sudo ./beacon_flooder.py

Flow: animated intro → Name of ESSID: prompt → spam until ESC.
Quick examples
bash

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

Full flag reference
Flag	Default	Description
-i, --interface	auto	Wireless interface (creates bfmon0 if missing)
-p, --prefix	—	SSID prefix (if absent, pygame prompt)
-n, --count	1000	Number of SSIDs (max 20000)
-c, --channels	6	Comma-separated channels
-R, --rate	0	Packets/s (0 = max)
-r, --repeat	0	Full rounds before stopping (0 = infinite)
-d, --duration	0	Duration in seconds (0 = infinite)
-P, --password	—	Password in vendor IE
--ssid-pass	off	Appends password to the SSID
-s, --suffix-len	2	Random chars after - (max 8)
-A, --alphabet	A-Z0-9	Suffix alphabet
--mode	random	random / seq / file
--file	—	SSID file (one per line)
--hidden	off	Hidden SSID flood (length 0)
--no-wpa	off	Open beacons, no RSN IE
--fast	off	Use tcpreplay (requires tcpreplay)
--kill	off	airmon-ng check kill before starting
--no-restore	off	Do not restore the interface on exit
--dry-run	off	Print SSIDs without transmitting
Runtime controls
Key	Phase	Action
ESC	Intro	Quit the application
ENTER	Prompt	Confirm ESSID and start spamming
BACKSPACE	Prompt	Delete last character
ESC	Prompt	Quit without spamming
ESC	Spam	Stop spamming and restore the interface
🏗️ Architecture
text

beacon_flooder.py
├── CLI CONSTANTS
│   ├── SSID_MAX, MAX_COUNT, MAX_SUFFIX
│   ├── RATES, RSN_BODY, VENDOR_OUI
│   └── DEFAULT_*
│
├── CLI FUNCTIONS  (identical to the headless version)
│   ├── run(), need(), phy_of(), list_interfaces()
│   ├── set_link(), set_channel()
│   ├── IfaceState  → prepare_monitor()
│   ├── random_mac(), build_beacon()
│   ├── encode_base(), unique_suffixes(), sanitize()
│   ├── build_ssids(), emit()
│   └── parse_args()
│
├── PYGAME ANIMATION
│   ├── Video constants (W, H, FPS, GRAVITY, ...)
│   ├── Line generators (random_line, hx, rip, ...)
│   ├── Boot            → scrolling boot log
│   ├── make_skull(), make_hammer()
│   ├── clip(), Shard   → shard physics
│   ├── make_shards()   → Voronoi clipping
│   ├── Particle        → delayed spring particles
│   └── Intro           → animation state machine
│
├── PYGAME FRONT-END
│   ├── PromptScene     → ESSID input
│   ├── SpamScene       → spam thread + live log
│   └── App             → main loop and transitions
│
└── main()              → dry-run or App().run()

Animation state machine
text

boot → black → skull_in → hold → hammer → hitstop
     → debris → crumble → breach → final

On the breach → final transition, Intro.done = True is set, which triggers the switch to PromptScene.
Threading

    The pygame main loop runs on the main thread (60 FPS).

    SpamScene.run_background() runs on a separate daemon thread, so the UI stays smooth even during massive sending.

    ESC sets SpamScene.stop = True; the thread finishes the current cycle, restores the interface, and sets finished = True.

🧪 Testing and debugging
Dry-run (no packets sent)
bash

./beacon_flooder.py -p "Test" -n 50 --dry-run

Prints generated SSIDs with repr(), ideal for verifying suffix/alphabet logic.
Interface check
bash

iw dev
iw dev wlan0 info

Monitor mode check
bash

sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
iw dev wlan0 info   # must say "type monitor"

Capture generated traffic (second terminal)
bash

sudo tcpdump -i wlan0mon -e -s 256 type mgt subtype beacon

Common issues
Symptom	Likely cause	Fix
scapy mancante	missing dependency	pip install scapy
serve root	launched without sudo	sudo ./beacon_flooder.py
nessuna interfaccia wireless trovata	driver/chipset	check iw dev, use -i
attivazione monitor fallita	chipset lacks monitor support	change adapter
canale X non impostabile	regulatory / driver	use channels 1–13 or check iw reg get
--fast richiede tcpreplay	binary missing	apt install tcpreplay
Animation lag	slow GPU/CPU	reduce FPS, close other processes
No beacon captured	injection unsupported	change adapter

    Note: some runtime messages are in Italian because the original CLI strings were preserved verbatim. This is intentional and documented under "Design notes".

📁 Repository structure
text

beacon-flooder/
├── beacon_flooder.py      # main script (CLI + animation + UI)
├── README.md              # this file
├── DISCLAIMER.md          # full legal disclaimer (mirrors the section above)
├── LICENSE                # MIT
├── requirements.txt       # scapy, pygame
└── examples/
    ├── ssid_sample.txt    # sample SSID file
    └── run_lab.sh         # wrapper for shielded lab

requirements.txt
txt

scapy>=2.5.0
pygame>=2.5.0

examples/ssid_sample.txt
txt

FreeWiFi
GuestNetwork
IoT-Device
Printer-HP
Home
Office

examples/run_lab.sh
bash

#!/usr/bin/env bash
# Run ONLY in an authorized, RF-shielded laboratory.
set -euo pipefail
IFACE="${1:-wlan0mon}"
sudo ./beacon_flooder.py -i "$IFACE" -p "LAB-" -n 500 -c 6 -d 20

❓ FAQ

Does the animation slow down the spam?
No: spam runs on a separate daemon thread, the UI stays at 60 FPS.

Can I skip the animation?
There is no dedicated flag, but you can press ESC in the intro to exit and use --dry-run to test SSID generation only. If you want a skip, open a PR.

Does it work on Windows/macOS?
No: it depends on iw, ip, and the Linux monitor mode model. On Windows/macOS use a Linux VM with USB passthrough.

Can I use it with aircrack-ng?
Yes, the logic is compatible: airmon-ng start wlan0 → -i wlan0mon.

Which chipsets work?
Atheros AR9271, Ralink RT3070, Realtek RTL8812AU/8814AU, MediaTek MT7612U. Avoid Broadcom and most integrated Intel.

Why does the prompt ask for the ESSID even if I pass -p?
If -p is present, the prompt is skipped and spam starts directly. The prompt appears only when -p, --file, and --hidden are all missing.

How do I stop everything quickly?
ESC during spam, or Ctrl+C in the terminal. In both cases the interface is restored (unless --no-restore).

Can I contribute?
Yes, but every PR must respect the disclaimer and must not introduce offensive features (e.g., deauth, evil twin, credential harvesting). PRs violating this rule will be closed without discussion.
🧭 Design notes

    The CLI functions (run, need, phy_of, list_interfaces, set_link, set_channel, IfaceState, prepare_monitor, random_mac, build_beacon, encode_base, unique_suffixes, sanitize, build_ssids, emit, parse_args) are preserved verbatim from the original headless tool. This guarantees identical packet-generation behavior.

    The animation classes and helpers (mono, hx, rip, random_line, Boot, make_skull, make_hammer, clip, Shard, make_shards, Particle, Intro) are preserved verbatim, except for the single text change "DATA BREACH EXPOSER" → "BEACON FLOODER".

    The only addition to Intro is self.done = True on the breach → final transition, which signals the front-end that the animation has ended without altering any drawing or physics logic.

    Italian strings inside CLI runtime messages (e.g., serve root, canale X non impostabile) are intentionally kept as-is to avoid touching the original functions. The README documents this.
