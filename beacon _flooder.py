#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
beacon_flood.py — beacon spammer 802.11 


Uso:
  sudo ./beacon_flood.py
  sudo ./beacon_flood.py -p "TIM-" -n 5000 -c 1,6,11 --fast
  sudo ./beacon_flood.py -p "Casa" -n 800 --suffix-len 1
  sudo ./beacon_flood.py --file ssid.txt -n 3000 --hidden
  sudo ./beacon_flood.py -p test -n 20 --dry-run


"""

import argparse
import os
import random
import shutil
import signal
import string
import subprocess
import sys
import time

try:
    from scapy.all import (
        Dot11, Dot11Beacon, Dot11Elt, RadioTap, conf, sendp, sendpfast,
    )
except ImportError:
    sys.exit("scapy mancante:  pip install --break-system-packages scapy")

SSID_MAX = 32
MAX_COUNT = 20000
MAX_SUFFIX = 8
DEFAULT_COUNT = 1000
DEFAULT_SUFFIX_LEN = 2
DEFAULT_ALPHABET = string.ascii_uppercase + string.digits

RATES = b"\x82\x84\x8b\x96\x0c\x12\x18\x24"

RSN_BODY = (
    b"\x01\x00"
    b"\x00\x0f\xac\x04"
    b"\x01\x00\x00\x0f\xac\x04"
    b"\x01\x00\x00\x0f\xac\x02"
    b"\x00\x00"
)

VENDOR_OUI = b"\x00\x50\xf2\x99"

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def need(tool):
    if shutil.which(tool) is None:
        sys.exit(f"tool richiesto non trovato: {tool}")


def phy_of(iface):
    try:
        return os.path.basename(os.readlink(f"/sys/class/net/{iface}/phy80211"))
    except OSError:
        return None


def list_interfaces():
    found = []
    try:
        res = run(["iw", "dev"])
        if res.returncode == 0:
            cur = None
            for line in res.stdout.splitlines():
                s = line.strip()
                if s.startswith("Interface "):
                    cur = s.split(None, 1)[1]
                    found.append([cur, "managed"])
                elif s.startswith("type ") and cur:
                    found[-1][1] = s.split(None, 1)[1]
    except FileNotFoundError:
        pass
    if not found:
        try:
            for name in os.listdir("/sys/class/net"):
                if os.path.isdir(f"/sys/class/net/{name}/wireless"):
                    found.append([name, "unknown"])
        except OSError:
            pass
    return [(n, t) for n, t in found]


def set_link(iface, state):
    run(["ip", "link", "set", "dev", iface, state])


def set_channel(iface, ch):
    r = run(["iw", "dev", iface, "set", "channel", str(ch)])
    if r.returncode != 0:
        print(f"\n[!] canale {ch} non impostabile: "
              f"{(r.stderr or r.stdout).strip()}")


class IfaceState:
    def __init__(self):
        self.name = None
        self.created = False
        self.orig_type = None
        self.done = False

    def restore(self):
        if self.done or not self.name:
            return
        self.done = True
        set_link(self.name, "down")
        if self.created:
            run(["iw", "dev", self.name, "del"])
        else:
            run(["iw", "dev", self.name, "set", "type", self.orig_type or "managed"])
            set_link(self.name, "up")


def prepare_monitor(explicit):
    st = IfaceState()

    if explicit:
        st.name = explicit
        st.orig_type = dict(list_interfaces()).get(explicit, "managed")
        if st.orig_type != "monitor":
            set_link(explicit, "down")
            r = run(["iw", "dev", explicit, "set", "type", "monitor"])
            if r.returncode != 0:
                raise SystemExit(f"impossibile mettere {explicit} in monitor: "
                                 f"{(r.stderr or r.stdout).strip()}")
    else:
        existing = [n for n, t in list_interfaces() if t == "monitor"]
        if existing:
            st.name = existing[0]
            st.orig_type = "monitor"
        else:
            target = next(((n, t) for n, t in list_interfaces() if phy_of(n)), None)
            if not target:
                raise SystemExit("nessuna interfaccia wireless trovata")
            name, _ = target
            phy = phy_of(name)
            set_link(name, "down")
            r = run(["iw", "phy", phy, "interface", "add", "bfmon0",
                     "type", "monitor"])
            if r.returncode == 0:
                st.name, st.created = "bfmon0", True
            else:
                r = run(["iw", "dev", name, "set", "type", "monitor"])
                if r.returncode != 0:
                    raise SystemExit("attivazione monitor fallita: "
                                     f"{(r.stderr or r.stdout).strip()}")
                st.name, st.orig_type = name, "managed"

    set_link(st.name, "up")
    run(["ip", "link", "set", "dev", st.name, "txqueuelen", "1000"])

    info = run(["iw", "dev", st.name, "info"]).stdout
    if "type monitor" not in info:
        st.restore()
        raise SystemExit(f"{st.name} non è in monitor mode")
    return st


def random_mac():
    b = [random.getrandbits(8) for _ in range(6)]
    b[0] = (b[0] & 0xFC) | 0x02
    return ":".join(f"{x:02x}" for x in b)


def build_beacon(ssid, bssid, privacy, note):
    """Restituisce (frame_con_canale_a_0, offset_del_byte_canale)."""
    cap = 0x0001 | 0x0020 | 0x0400
    if privacy:
        cap |= 0x0010

    head = bytes(
        RadioTap()
        / Dot11(type=0, subtype=8,
                addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid)
        / Dot11Beacon(timestamp=int(time.time() * 1_000_000) & 0xFFFFFFFFFFFFFFFF,
                      beacon_interval=100, cap=cap)
        / Dot11Elt(ID=0, info=ssid)
        / Dot11Elt(ID=1, info=RATES)
    )

    tail = b"\x2a\x01\x00"                       # ERP
    if privacy:
        tail += bytes([48, len(RSN_BODY)]) + RSN_BODY
    if note:
        nb = note.encode()[:64]
        tail += bytes([221, len(VENDOR_OUI) + len(nb)]) + VENDOR_OUI + nb

    ds_off = len(head) + 2
    return head + b"\x03\x01\x00" + tail, ds_off

def encode_base(num, alphabet, width):
    base = len(alphabet)
    out = []
    for _ in range(width):
        out.append(alphabet[num % base])
        num //= base
    return "".join(reversed(out))


def unique_suffixes(n, length, alphabet, extra=0):
    """n suffissi distinti, più una scorta limitata allo spazio residuo."""
    if len(alphabet) < 2:
        return [alphabet * length] * n
    space = len(alphabet) ** length
    while space < n:
        length += 1
        if length > MAX_SUFFIX:
            sys.exit(f"troppi SSID per un suffisso da {MAX_SUFFIX} caratteri")
        space = len(alphabet) ** length
    take = min(n + extra, space)
    return [encode_base(i, alphabet, length)
            for i in random.sample(range(space), take)]


def sanitize(text):
    return text.encode("utf-8", "replace")[:SSID_MAX]


def build_ssids(args):
    if args.hidden:
        return [b""] * args.count

    lines = None
    if args.mode == "file":
        with open(args.file, encoding="utf-8", errors="replace") as fh:
            lines = [ln.strip() for ln in fh if ln.strip()]
        if not lines:
            sys.exit(f"file vuoto: {args.file}")

    suffixes = unique_suffixes(args.count, args.suffix_len,
                               args.alphabet or DEFAULT_ALPHABET,
                               extra=args.count // 4 + 32)

    out, seen, i = [], set(), 0
    while len(out) < args.count and i < len(suffixes):
        suf = suffixes[i]
        i += 1

        if args.mode == "file":
            body = lines[len(out) % len(lines)]
            body = f"{body}-{suf}"
            if args.prefix:
                body = f"{args.prefix}-{body}"
        elif args.mode == "seq":
            body = f"{args.prefix}-{suf}" if args.prefix else suf
        else:
            body = f"{args.prefix}-{suf}" if args.prefix else suf

        if args.ssid_pass and args.password:
            body = f"{body}-{args.password}"

        key = sanitize(body)
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(key)

    if len(out) < args.count:
        print(f"[!] generati {len(out)} SSID invece di {args.count} "
              f"(prefisso troppo lungo o spazio esaurito)")
    return out


def emit(frames, iface, rate, fast):
    if fast:
        kw = {"iface": iface, "file_cache": True}
        if rate:
            kw["pps"] = rate
        sendpfast(frames, **kw)
    else:
        sendp(frames, iface=iface, inter=(1.0 / rate if rate else 0), verbose=False)


def parse_args():
    p = argparse.ArgumentParser(
        description="Beacon spammer 802.11 (dimostrativo).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Uso:")[1] if "Uso:" in __doc__ else None)

    p.add_argument("-i", "--interface", help="interfaccia wireless (default: auto)")
    p.add_argument("-p", "--prefix", help="prefisso SSID")
    p.add_argument("-n", "--count", type=int, default=DEFAULT_COUNT,
                   help=f"numero di SSID finti (default {DEFAULT_COUNT}, "
                        f"max {MAX_COUNT})")
    p.add_argument("-c", "--channels", default=None,
                   help="canali separati da virgola (default: canale 6)")
    p.add_argument("-R", "--rate", type=int, default=0,
                   help="packet/s (0 = massima velocità)")
    p.add_argument("-r", "--repeat", type=int, default=0,
                   help="giri completi prima di fermarsi (0 = infinito)")
    p.add_argument("-d", "--duration", type=float, default=0,
                   help="durata in secondi (0 = infinito)")
    p.add_argument("-P", "--password", default=None,
                   help="password veicolata nel vendor IE")
    p.add_argument("--ssid-pass", action="store_true",
                   help="aggiunge la password anche in coda all'SSID")
    p.add_argument("-s", "--suffix-len", type=int, default=DEFAULT_SUFFIX_LEN,
                   help=f"caratteri casuali dopo il '-' "
                        f"(default {DEFAULT_SUFFIX_LEN})")
    p.add_argument("-A", "--alphabet", default=DEFAULT_ALPHABET,
                   help="alfabeto del suffisso (default A-Z0-9)")
    p.add_argument("--mode", choices=("random", "seq", "file"), default="random")
    p.add_argument("--file", help="file di SSID (una per riga)")
    p.add_argument("--hidden", action="store_true",
                   help="flood di SSID nascosti (lunghezza 0)")
    p.add_argument("--no-wpa", action="store_true", help="beacon aperti, senza RSN")
    p.add_argument("--fast", action="store_true",
                   help="usa tcpreplay (molto più veloce)")
    p.add_argument("--kill", action="store_true",
                   help="airmon-ng check kill prima di partire")
    p.add_argument("--no-restore", action="store_true",
                   help="non ripristinare l'interfaccia all'uscita")
    p.add_argument("--dry-run", action="store_true", help="solo stampa gli SSID")
    args = p.parse_args()

    if not 1 <= args.count <= MAX_COUNT:
        p.error(f"--count deve essere tra 1 e {MAX_COUNT}")
    if not 0 <= args.suffix_len <= MAX_SUFFIX:
        p.error(f"--suffix-len deve essere tra 0 e {MAX_SUFFIX}")
    if args.file and args.mode != "file":
        args.mode = "file"
    if args.mode == "file" and not args.file:
        p.error("--mode file richiede --file")
    if args.channels:
        try:
            args.channel_list = [int(c) for c in args.channels.split(",") if c]
        except ValueError:
            p.error("--channels non valido")
        if not args.channel_list:
            p.error("--channels vuoto")
    else:
        args.channel_list = [6]
    if args.fast and shutil.which("tcpreplay") is None:
        p.error("--fast richiede tcpreplay (apt install tcpreplay)")
    return args


def main():
    args = parse_args()
    conf.verb = 0

    if os.geteuid() != 0 and not args.dry_run:
        sys.exit("serve root per l'iniezione dei pacchetti")

    if not args.prefix and not args.file and not args.hidden:
        try:
            args.prefix = input("cosa spammare? ").strip()
        except KeyboardInterrupt:
            sys.exit(0)
        if not args.prefix:
            sys.exit("prefisso vuoto")

    print(f"[*] {args.count} SSID, suffisso {args.suffix_len} "
          f"su '{args.alphabet}'")

    ssids = build_ssids(args)

    if args.dry_run:
        for s in ssids:
            print(repr(s.decode("utf-8", "replace")))
        print(f"\n{len(ssids)} SSID su {len(args.channel_list)} canale/i, "
              f"suffisso da {args.suffix_len}")
        return

    need("iw")
    need("ip")
    if args.kill and shutil.which("airmon-ng"):
        print("[*] fermo NetworkManager/wpa_supplicant")
        run(["airmon-ng", "check", "kill"])

    state = prepare_monitor(args.interface)
    print(f"[*] interfaccia: {state.name} (monitor), canali {args.channel_list}")

    try:
        pool = [build_beacon(ssid, random_mac(), not args.no_wpa, args.password)
                for ssid in ssids]

        cache = {}

        def frames_for(ch):
            if ch not in cache:
                cache[ch] = [f[:off] + bytes([ch]) + f[off + 1:] for f, off in pool]
            return cache[ch]

        per_round = len(pool) * len(args.channel_list)
        print(f"[*] {len(pool)} BSSID finti, {per_round} frame per giro "
              f"({args.rate or 'max'} pkt/s)")
        if per_round > 50000:
            print("[!] giro molto grande: usa --fast per non perdere pacchetti")

        start = last = time.time()
        total = rounds = 0
        interrupt = False

        def on_signal(_sig, _frm):
            nonlocal interrupt
            interrupt = True

        signal.signal(signal.SIGINT, on_signal)
        signal.signal(signal.SIGTERM, on_signal)

        while not interrupt:
            for ch in args.channel_list:
                set_channel(state.name, ch)
                emit(frames_for(ch), state.name, args.rate, args.fast)
                total += len(pool)
                rounds += 1

                now = time.time()
                if now - last >= 1:
                    last = now
                    print(f"\r  {total} beacon | {total / (now - start):.0f} pkt/s"
                          f" | giro {rounds} | canale {ch}   ", end="", flush=True)

                if interrupt:
                    break
                if args.repeat and rounds >= args.repeat * len(args.channel_list):
                    interrupt = True
                if args.duration and now - start >= args.duration:
                    interrupt = True

        dur = time.time() - start
        print(f"\n[+] inviati {total} beacon in {dur:.1f}s "
              f"({total / max(dur, 0.001):.0f} pkt/s medi)")
    finally:
        if not args.no_restore:
            state.restore()
            print(f"[*] {state.name} ripristinata")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
        sys.exit(0)
