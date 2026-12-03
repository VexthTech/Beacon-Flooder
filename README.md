# 📡 Beacon Flood — 802.11 Beacon Spammer

![Beacon Flood](assets/beacon-flood-hero.svg)

**A demonstrative 802.11 beacon spammer written in Python 3 using [Scapy](https://scapy.net/).**

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-0.29-1D8EC8?logoColor=white)
![Wireless](https://img.shields.io/badge/Wireless-802.11-06B6D4)
![Purpose](https://img.shields.io/badge/Purpose-Educational%20%26%20Research-8A2BE2)

> ⚠️ **Disclaimer** — This tool is provided for **educational, research and authorized testing purposes only**. Injecting 802.11 frames may be illegal in your country. Use it **only** on networks and hardware you own or have explicit written permission to test. The author assumes no liability for misuse.

## 📑 Table of Contents

- [✨ Features](#-features)
- [📦 Requirements](#-requirements)
- [🚀 Installation](#-installation)
- [🖥️ Usage](#-usage)
- [⚙️ Command-Line Options](#-command-line-options)
- [🧪 Examples](#-examples)
- [🔬 How It Works](#-how-it-works)
- [🎛️ SSID Generation Modes](#-ssid-generation-modes)
- [🔌 Interface Handling](#-interface-handling)
- [🛡️ Safety & Restoration](#-safety--restoration)
- [🧯 Troubleshooting](#-troubleshooting)
- [❓ Frequently Asked Questions](#-frequently-asked-questions)
- [⚖️ Legal Notice](#-legal-notice)
- [🙏 Credits](#-credits)

## ✨ Features

- 📶 **Fake SSID/BSSID generation** — up to **20,000** unique SSIDs per run
- 🎲 **Randomized BSSIDs** — locally-administered MAC addresses for every beacon
- 📡 **Multi-channel support** — cycle through channels (e.g. `1,6,11`) automatically
- 🔐 **WPA2/RSN or open beacons** — toggle with `--no-wpa`
- 🔑 **Password propagation** — embed a password in a vendor-specific IE and/or append it to the SSID
- 🥷 **Hidden SSID flood** — zero-length SSIDs (`--hidden`)
- 📄 **File-based SSID list** — load names from a text file
- ⚡ **`tcpreplay` acceleration** — `--fast` for high packet rates
- 🛠️ **Automatic monitor mode** — creates or reuses a monitor interface
- ♻️ **Automatic interface restoration** — restores the original state on exit (unless `--no-restore`)
- 🧪 **Dry-run mode** — preview generated SSIDs without sending anything
- 🛑 **Graceful shutdown** — `SIGINT`/`SIGTERM` handled cleanly

## 📦 Requirements

| Component | Notes |
|---|---|
| **Python** | 3.8+ |
| **Scapy** | `pip install --break-system-packages scapy` |
| **`iw`** | Wireless configuration (`apt install iw`) |
| **`ip`** | `iproute2` (usually preinstalled) |
| **`tcpreplay`** | *Optional* — required only for `--fast` (`apt install tcpreplay`) |
| **`aircrack-ng`** | *Optional* — used by `--kill` (`apt install aircrack-ng`) |
| **Root privileges** | Required for packet injection |

## 🚀 Installation

```bash
# Install dependencies (Debian/Ubuntu)
sudo apt update
sudo apt install -y python3 python3-pip iw iproute2
pip install --break-system-packages scapy

# Optional
sudo apt install -y tcpreplay aircrack-ng

# Make the script executable
chmod +x wifiSpammer.py
```

## 🖥️ Usage

```bash
sudo ./wifiSpammer.py [options]
```

Run `sudo ./wifiSpammer.py --help` for the full option list.

## ⚙️ Command-Line Options

| Flag | Description | Default |
|---|---|---|
| `-i`, `--interface` | Wireless interface to use | auto-detect |
| `-p`, `--prefix` | SSID prefix (e.g. `"TIM-"`) | interactive prompt |
| `-n`, `--count` | Number of fake SSIDs (1 – 20000) | `1000` |
| `-c`, `--channels` | Comma-separated channel list | `6` |
| `-R`, `--rate` | Packets per second (`0` = max) | `0` |
| `-r`, `--repeat` | Full rounds before stopping (`0` = infinite) | `0` |
| `-d`, `--duration` | Duration in seconds (`0` = infinite) | `0` |
| `-P`, `--password` | Password carried in the vendor IE | *none* |
| `--ssid-pass` | Also append the password to the SSID | off |
| `-s`, `--suffix-len` | Random suffix length after `-` (0 – 8) | `2` |
| `-A`, `--alphabet` | Suffix alphabet | `A-Z0-9` |
| `--mode` | `random`, `seq`, or `file` | `random` |
| `--file` | File with one SSID per line | *none* |
| `--hidden` | Flood hidden SSIDs (length 0) | off |
| `--no-wpa` | Open beacons, no RSN IE | off |
| `--fast` | Use `tcpreplay` (requires tcpreplay) | off |
| `--kill` | Run `airmon-ng check kill` first | off |
| `--no-restore` | Do **not** restore the interface on exit | off |
| `--dry-run` | Only print the SSIDs, send nothing | off |

## 🧪 Examples

### Basic flood

```bash
sudo ./wifiSpammer.py -p "TIM-" -n 5000
```

### Multi-channel + high speed

```bash
sudo ./wifiSpammer.py -p "TIM-" -n 5000 -c 1,6,11 --fast
```

### Short suffix for a dense SSID space

```bash
sudo ./wifiSpammer.py -p "Casa" -n 800 --suffix-len 1
```

### Hidden SSID flood from a file

```bash
sudo ./wifiSpammer.py --file ssid.txt -n 3000 --hidden
```

### Password in vendor IE + SSID

```bash
sudo ./wifiSpammer.py -p "FreeWiFi" -P "hunter2" --ssid-pass
```

### Dry run (no injection, no root required)

```bash
sudo ./wifiSpammer.py -p test -n 20 --dry-run
```

### Bounded run: 10 rounds or 60 seconds

```bash
sudo ./wifiSpammer.py -p "Lab" -n 2000 -c 1,6,11 -r 10 -d 60
```

## 🔬 How It Works

### 1. Argument parsing

`parse_args()` validates the CLI, resolves the channel list, and ensures the `--fast` / `--file` / `--mode` combinations are consistent.

### 2. SSID generation

`build_ssids()` produces the list of SSIDs according to the selected mode (see below). Each SSID is:

- prefixed with `--prefix`
- suffixed with a random, unique string from `--alphabet`
- optionally extended with `-<password>` when `--ssid-pass` is set
- truncated to **32 bytes** (802.11 SSID limit) via `sanitize()`

### 3. Monitor mode setup

`prepare_monitor()`:

1. Reuses an existing `monitor` interface if present, **or**
2. Creates a new monitor interface (`bfmon0`) on the first wireless PHY, **or**
3. Falls back to switching the chosen interface to monitor mode.

The original type is stored in `IfaceState` so it can be restored later.

### 4. Beacon construction

`build_beacon()` assembles a frame with Scapy:

```
RadioTap
└── Dot11 (type=0, subtype=8)      # management / beacon
    └── Dot11Beacon
        ├── Dot11Elt(ID=0)         # SSID
        ├── Dot11Elt(ID=1)         # Supported rates
        ├── DS Parameter Set       # channel byte (patched per channel)
        ├── ERP IE
        ├── RSN IE (if WPA)        # RSN_BODY
        └── Vendor IE (if -P)      # OUI 00:50:F2:99 + password
```

The frame is built **once per SSID**, and the DS-parameter channel byte is patched on the fly for each channel in `frames_for(ch)` (cached per channel for speed).

![Beacon frame structure](assets/beacon-frame.svg)

### 5. Transmission loop

For each channel in `--channel_list`:

1. Set the interface channel with `iw dev … set channel`
2. Send the cached frames via `sendp()` or `sendpfast()`
3. Update counters, check `--repeat` / `--duration` limits

### 6. Cleanup

The `finally` block calls `IfaceState.restore()`:

- brings the interface down
- deletes it if it was created, **or** restores its original type
- brings it back up

## 🎛️ SSID Generation Modes

| Mode | Behavior |
|---|---|
| `random` (default) | SSIDs are `<prefix>-<random-suffix>` with a random unique suffix |
| `seq` | Deterministic suffix space sampled randomly without replacement |
| `file` | Cycles through lines from `--file`, each combined with a unique suffix |
| `--hidden` | Overrides everything — emits `count` zero-length SSIDs |

Suffixes are generated by `unique_suffixes()`, which:

- computes the suffix space `len(alphabet) ** length`
- enlarges the suffix length if needed (up to `MAX_SUFFIX = 8`)
- samples **without replacement** to guarantee uniqueness
- keeps a small reserve (`count // 4 + 32`) for collision avoidance with the prefix

## 🔌 Interface Handling

The script never assumes a specific interface name. It resolves one in this order:

1. `--interface` if provided
2. The first interface already in `monitor` mode
3. A newly created `bfmon0` on the first available wireless PHY
4. A fallback: switch the first wireless interface to monitor mode

The `IfaceState` class records:

- `name` — interface name
- `created` — whether the script created it
- `orig_type` — original mode (`managed`, etc.)

…so `restore()` can undo everything on exit.

## 🛡️ Safety & Restoration

| Mechanism | Purpose |
|---|---|
| `finally: state.restore()` | Always restores the interface, even on exceptions |
| `--no-restore` | Opt-out for advanced users who want to keep the monitor interface |
| `SIGINT` / `SIGTERM` handlers | Sets `interrupt` flag so the loop exits cleanly |
| `--dry-run` | Validates SSID generation without root or injection |
| `--duration` / `--repeat` | Bounded runs for testing |

> 💡 If the script is killed with `SIGKILL`, restoration is skipped — run
> `sudo ip link set <iface> down && sudo iw dev <iface> set type managed && sudo ip link set <iface> up`
> manually.

## 🧯 Troubleshooting

| Symptom | Fix |
|---|---|
| `scapy missing` | `pip install --break-system-packages scapy` |
| `root is required…` | Run with `sudo` |
| `no wireless interface found` | Check `iw dev`; the adapter may need `--interface` |
| `cannot set channel N` | Regulatory domain may block it; try `iw reg set` or another channel |
| `monitor mode activation failed` | Another process may hold the interface; try `--kill` or `airmon-ng check kill` |
| `--fast requires tcpreplay` | `sudo apt install tcpreplay` |
| Low packet rate | Use `--fast`, reduce `--count`, or use a single channel |
| Interface left in monitor mode | `sudo ip link set <iface> down && sudo iw dev <iface> set type managed && sudo ip link set <iface> up` |

## ❓ Frequently Asked Questions

<details>
<summary><strong>Do I really need root privileges?</strong></summary>

<p>

Yes. Sending raw 802.11 frames requires elevated privileges. The tool is normally executed with <code>sudo ./wifiSpammer.py</code>.

</p>
</details>

<details>
<summary><strong>How do I stop the flood?</strong></summary>

<p>

Press <code>Ctrl+C</code> (or send <code>SIGTERM</code>). The script installs <code>SIGINT</code>/<code>SIGTERM</code> handlers that set an interrupt flag, so the transmission loop exits cleanly and the interface is restored.

</p>
</details>

<details>
<summary><strong>Which channel should I use?</strong></summary>

<p>

Channels <code>1</code>, <code>6</code> and <code>11</code> are the classic non-overlapping ones. Pass your preferred list via <code>--channels 1,6,11</code>.

riga 297

</p>
</details>

<details>
<summary><strong>Can I use my own SSID list?</strong></summary>

<p>

Yes. Use <code>--mode file</code> together with the <code>--file</code> option; the file must contain one SSID per line.

</p>
</details>

<details>
<summary><strong>What is the maximum number of SSIDs per run?</strong></summary>

<p>

Up to <strong>20,000</strong> unique SSIDs per run with the default <code>random</code> mode.

</p>
</details>

<details>
<summary><strong>What does <code>--fast</code> change?</strong></summary>

<p>

It switches the transmission backend from <code>sendp()</code> to Scapy's <code>sendpfast()</code> (which relies on <code>tcpreplay</code>) for much higher packet rates.

</p>
</details>

## ⚖️ Legal Notice

This software is distributed **as-is**, without warranty of any kind. Beacon flooding can:

- disrupt Wi-Fi networks and client devices
- violate radio communication regulations (FCC, OFCOM, AGCOM, BNetzA, …)
- breach computer-misuse laws in many jurisdictions

**You are solely responsible** for how you use this tool. The author does not condone or support an illegal or unauthorized use. Always obtain **explicit permission** before testing on any network you do not own.

## 🙏 Credits

- **VEXTH TECH** — author and maintainer of Beacon Flood
- [Scapy](https://scapy.net/) — packet crafting and sniffing library used to build the frames
- [Aircrack-ng](https://www.aircrack-ng.org/) — wireless auditing suite used for monitor-mode handling (`--kill`)
- [tcpreplay](https://github.com/broyers/tcpreplay) — packet replay engine used by `--fast`

### 💜 VEXTH TECH

**VEXTH TECH** is the team behind Beacon Flood, a demonstrative project aimed at showcasing the power and flexibility of Scapy for 802.11 frame crafting.

---

*Built with Python 3, Scapy, and a healthy respect for the 802.11 standard.*
