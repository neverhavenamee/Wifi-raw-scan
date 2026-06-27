"""
wifi_scanner.py
===============
Command line interface (CLI) for the raw-packet Wi-Fi scanner tool.

Flow:  native_wifi (gets raw bytes)  ->  ie_parser (decodes each byte)  ->  print.

Usage:
    python wifi_scanner.py                 # Summary table
    python wifi_scanner.py --sort rssi     # Sort by signal
    python wifi_scanner.py --ssid FPT      # Filter by name
    python wifi_scanner.py --hex           # Print hex dump of IEs + TLV tree for each AP
    python wifi_scanner.py --json          # Output JSON to stdout
    python wifi_scanner.py --no-scan       # Use recent scan results (fast)
"""

from __future__ import annotations

import argparse
import json
import platform
import sys

import ie_parser

# Choose backend to get raw bytes depending on OS.
#   Windows -> native_wifi.py  (wlanapi.dll)
#   Linux   -> linux_wifi.py   (netlink / nl80211)
_OS = platform.system()
if _OS == "Windows":
    import windows.native_wifi as _backend
elif _OS == "Linux":
    import linux.linux_wifi as _backend
else:
    _backend = None


def scan(trigger_scan: bool = True) -> list[dict]:
    """Scans and returns a list of decoded records (dict). Shared by web/CLI."""
    if _backend is None:
        raise RuntimeError(
            f"OS '{_OS}' is not supported. The tool runs on Windows or Linux.")
    raw_list = _backend.get_raw_bss_list(trigger_scan=trigger_scan)
    return [ie_parser.summarize(b) for b in raw_list]


# ---------------------------------------------------------------------------
# Console table printing (custom implementation, no external libraries)
# ---------------------------------------------------------------------------

COLUMNS = [
    ("SSID", "ssid", 22),
    ("BSSID (MAC)", "bssid", 17),
    ("Security", "security", 17),
    ("Cipher", "cipher", 14),
    ("Ch", "channel", 4),
    ("Band", "band", 7),
    ("PHY", "phy", 19),
    ("RSSI", "rssi_dbm", 6),
    ("Sta", "stations", 4),
]


def _cell(rec: dict, key: str) -> str:
    v = rec.get(key)
    if v is None:
        return "-"
    if key == "rssi_dbm":
        return f"{v}dBm"
    return str(v)


def print_table(records: list[dict]) -> None:
    header = "  ".join(f"{title:<{wdt}}" for title, _, wdt in COLUMNS)
    print(header)
    print("  ".join("-" * wdt for _, _, wdt in COLUMNS))
    for r in records:
        row = "  ".join(f"{_cell(r, key)[:wdt]:<{wdt}}" for _, key, wdt in COLUMNS)
        print(row)
    print(f"\nTotal: {len(records)} APs (BSSID).")


def _hexdump(data_hex: str, width: int = 16) -> str:
    """Prints hex dump in format: offset | byte | ascii from hex string 'aa bb cc'."""
    by = bytes(int(x, 16) for x in data_hex.split())
    lines = []
    for off in range(0, len(by), width):
        chunk = by[off:off + width]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {off:04x}  {hexs:<{width*3}}  {ascii_}")
    return "\n".join(lines)


def print_hex_detail(records: list[dict]) -> None:
    """Illustrates 'reading bytes': raw IE hex dump + decoded TLV tree."""
    for r in records:
        print("=" * 78)
        print(f"SSID: {r['ssid']}   BSSID: {r['bssid']}   "
              f"Capability: 0x{r['capability']:04x} "
              f"(Privacy bit = {'1' if r['privacy_bit'] else '0'})")
        print(f"Raw IE block ({r['ie_len']} bytes):")
        print(_hexdump(r["ie_hex"]))
        print("Decoded Information Elements (TLV) tree:")
        for e in r["elements"]:
            note = f"  -> {e['decoded']}" if e["decoded"] else ""
            print(f"  [tag {e['id']:>3}] {e['name']:<24} len={e['length']:<3}"
                  f"{note}")
        print()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Scan Wi-Fi and parse raw 802.11 packets (Windows/Linux).")
    ap.add_argument("--sort", choices=["rssi", "ssid", "channel"], default="rssi",
                    help="Sort results (default: rssi).")
    ap.add_argument("--ssid", help="Only show APs with SSID containing this string.")
    ap.add_argument("--hex", action="store_true",
                    help="Print hex dump of IEs + TLV tree for each AP.")
    ap.add_argument("--json", action="store_true",
                    help="Output JSON to stdout (including raw bytes + elements).")
    ap.add_argument("--no-scan", action="store_true",
                    help="Use the last scan results, do not trigger a new scan.")
    args = ap.parse_args(argv)

    try:
        records = scan(trigger_scan=not args.no_scan)
    except OSError as exc:
        print(f"Error accessing Native Wifi API: {exc}", file=sys.stderr)
        return 1

    if args.ssid:
        key = args.ssid.lower()
        records = [r for r in records if key in r["ssid"].lower()]

    if args.sort == "rssi":
        records.sort(key=lambda r: r["rssi_dbm"], reverse=True)
    elif args.sort == "ssid":
        records.sort(key=lambda r: (r["ssid"].lower(), -r["rssi_dbm"]))
    elif args.sort == "channel":
        records.sort(key=lambda r: (r["channel"], -r["rssi_dbm"]))

    if args.json:
        print(json.dumps(records, ensure_ascii=False, indent=2))
    elif args.hex:
        print_hex_detail(records)
    else:
        print_table(records)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
