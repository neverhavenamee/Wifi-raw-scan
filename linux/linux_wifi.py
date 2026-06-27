"""
linux_wifi.py
=============
Linux backend for WiFi Raw-Packet Scanner — equivalent to native_wifi.py (Windows).

Same philosophy as Windows version: DO NOT call high-level tools (nmcli/iw) to get
pre-parsed info. Instead, fetch the **RAW Information Elements byte block** and let
ie_parser extract every byte.

On Linux, this raw byte block resides in the netlink attribute **NL80211_BSS_INFORMATION_ELEMENTS**
(equivalent to Windows' ulIeOffset/ulIeSize). We communicate directly with the kernel
via **generic netlink / nl80211** using raw sockets (Python standard library only).

Flow:
  1. Open AF_NETLINK / NETLINK_GENERIC socket.
  2. Ask for "nl80211" family id via CTRL (generic netlink controller).
  3. Find Wi-Fi interface (/sys/class/net/<if>/wireless) -> ifindex.
  4. Send NL80211_CMD_GET_SCAN as DUMP -> receive BSS list (latest scan results).
  5. For each BSS: extract BSSID, FREQUENCY, CAPABILITY, SIGNAL_MBM and raw IE block.

Note:
  - GET_SCAN returns LATEST scan results performed by the OS (NetworkManager...);
    usually doesn't require root. If the list is empty, let the system scan once
    (open Wi-Fi menu, or run `nmcli dev wifi rescan`) and run again.
  - This code is written according to nl80211 specs; run `python linux_wifi.py` on Linux
    to self-test.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field

# --- Netlink / generic netlink constants ---
NETLINK_GENERIC = 16
GENL_ID_CTRL = 0x10

NLM_F_REQUEST = 0x01
NLM_F_ACK = 0x04
NLM_F_ROOT = 0x100
NLM_F_MATCH = 0x200
NLM_F_DUMP = NLM_F_ROOT | NLM_F_MATCH

NLMSG_ERROR = 0x2
NLMSG_DONE = 0x3

# generic netlink controller
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2

# nl80211
NL80211_CMD_GET_SCAN = 32
NL80211_ATTR_IFINDEX = 3
NL80211_ATTR_BSS = 47

# Nested attributes inside NL80211_ATTR_BSS
NL80211_BSS_BSSID = 1
NL80211_BSS_FREQUENCY = 2
NL80211_BSS_BEACON_INTERVAL = 4
NL80211_BSS_CAPABILITY = 5
NL80211_BSS_INFORMATION_ELEMENTS = 6
NL80211_BSS_SIGNAL_MBM = 7
NL80211_BSS_BEACON_IES = 11


@dataclass
class RawBss:
    """Similar to native_wifi.RawBss — contains attributes needed by ie_parser.summarize()."""
    bssid: str
    phy_type_id: int
    phy_type_name: str
    rssi_dbm: int
    link_quality: int
    beacon_period: int
    timestamp: int
    center_freq_khz: int
    capability: int
    ie_bytes: bytes = field(repr=False)


# ---------------------------------------------------------------------------
# Netlink attribute packer/parser utilities (TLV of netlink)
# ---------------------------------------------------------------------------

def _nla(atype: int, data: bytes) -> bytes:
    alen = 4 + len(data)
    pad = (-alen) % 4
    return struct.pack("=HH", alen, atype) + data + b"\x00" * pad


def _parse_attrs(buf: bytes) -> dict[int, bytes]:
    """Returns {attr_type: payload_bytes}."""
    out: dict[int, bytes] = {}
    off = 0
    n = len(buf)
    while off + 4 <= n:
        alen, atype = struct.unpack_from("=HH", buf, off)
        if alen < 4:
            break
        out[atype & 0x7FFF] = buf[off + 4: off + alen]
        off += (alen + 3) & ~3
    return out


def _build_msg(mtype: int, flags: int, seq: int, cmd: int, attrs: bytes,
               version: int = 1) -> bytes:
    body = struct.pack("=BBH", cmd, version, 0) + attrs   # genlmsghdr + attrs
    mlen = 16 + len(body)
    hdr = struct.pack("=IHHII", mlen, mtype, flags, seq, 0)  # nlmsghdr
    return hdr + body


def _recv_messages(sock: socket.socket) -> list[tuple[int, bytes]]:
    """Receive until NLMSG_DONE; returns list of (msg_type, payload-after-nlmsghdr)."""
    msgs: list[tuple[int, bytes]] = []
    done = False
    while not done:
        data = sock.recv(65536)
        off = 0
        while off + 16 <= len(data):
            mlen, mtype, mflags, mseq, mpid = struct.unpack_from("=IHHII", data, off)
            if mlen < 16:
                break
            payload = data[off + 16: off + mlen]
            if mtype == NLMSG_DONE:
                done = True
                break
            if mtype == NLMSG_ERROR:
                err = struct.unpack_from("=i", payload, 0)[0]
                if err != 0:
                    raise OSError(-err, os.strerror(-err))
                done = True
                break
            msgs.append((mtype, payload))
            off += (mlen + 3) & ~3
    return msgs


# ---------------------------------------------------------------------------
# nl80211 steps
# ---------------------------------------------------------------------------

def _resolve_family_id(sock: socket.socket, name: bytes = b"nl80211") -> int:
    attrs = _nla(CTRL_ATTR_FAMILY_NAME, name + b"\x00")
    sock.send(_build_msg(GENL_ID_CTRL, NLM_F_REQUEST | NLM_F_ACK, 1,
                         CTRL_CMD_GETFAMILY, attrs))
    for mtype, payload in _recv_messages(sock):
        a = _parse_attrs(payload[4:])           # skip 4 bytes genlmsghdr
        if CTRL_ATTR_FAMILY_ID in a:
            return struct.unpack_from("=H", a[CTRL_ATTR_FAMILY_ID], 0)[0]
    raise RuntimeError("Failed to get nl80211 family id (is it supported by kernel?)")


def _find_wifi_ifindex() -> tuple[str, int]:
    base = "/sys/class/net"
    for name in sorted(os.listdir(base)):
        if os.path.isdir(os.path.join(base, name, "wireless")) or \
           os.path.exists(os.path.join(base, name, "phy80211")):
            return name, socket.if_nametoindex(name)
    raise RuntimeError("No Wi-Fi interface found (/sys/class/net/*/wireless).")


def _phy_name_from_freq(mhz: int) -> str:
    if 2400 <= mhz <= 2500:
        return "2.4 GHz"
    if 5000 <= mhz <= 5900:
        return "5 GHz"
    if 5925 <= mhz <= 7125:
        return "6 GHz"
    return ""


def get_raw_bss_list(trigger_scan: bool = True, scan_wait: float = 0.0) -> list[RawBss]:
    """
    Reads BSS list (latest scan results) and returns raw bytes for each AP.

    trigger_scan/scan_wait kept to maintain signature compatibility with Windows version;
    on Linux we just read existing scan results (GET_SCAN), we don't trigger new scan
    (which requires elevated privileges).
    """
    fam_sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
    try:
        fam_sock.bind((0, 0))
        family_id = _resolve_family_id(fam_sock)
        _, ifindex = _find_wifi_ifindex()

        attrs = _nla(NL80211_ATTR_IFINDEX, struct.pack("=I", ifindex))
        fam_sock.send(_build_msg(family_id, NLM_F_REQUEST | NLM_F_DUMP, 2,
                                 NL80211_CMD_GET_SCAN, attrs))
        messages = _recv_messages(fam_sock)
    finally:
        fam_sock.close()

    results: list[RawBss] = []
    for _mtype, payload in messages:
        top = _parse_attrs(payload[4:])              # skip genlmsghdr
        if NL80211_ATTR_BSS not in top:
            continue
        bss = _parse_attrs(top[NL80211_ATTR_BSS])

        bssid_raw = bss.get(NL80211_BSS_BSSID, b"\x00" * 6)[:6]
        bssid = ":".join("%02x" % b for b in bssid_raw)

        freq = (struct.unpack_from("=I", bss[NL80211_BSS_FREQUENCY], 0)[0]
                if NL80211_BSS_FREQUENCY in bss else 0)
        cap = (struct.unpack_from("=H", bss[NL80211_BSS_CAPABILITY], 0)[0]
               if NL80211_BSS_CAPABILITY in bss else 0)
        beacon_int = (struct.unpack_from("=H", bss[NL80211_BSS_BEACON_INTERVAL], 0)[0]
                      if NL80211_BSS_BEACON_INTERVAL in bss else 0)
        rssi = 0
        if NL80211_BSS_SIGNAL_MBM in bss:
            rssi = struct.unpack_from("=i", bss[NL80211_BSS_SIGNAL_MBM], 0)[0] // 100

        ie = bss.get(NL80211_BSS_INFORMATION_ELEMENTS) or \
            bss.get(NL80211_BSS_BEACON_IES) or b""

        results.append(RawBss(
            bssid=bssid,
            phy_type_id=0,
            phy_type_name=_phy_name_from_freq(freq),
            rssi_dbm=rssi,
            link_quality=0,
            beacon_period=beacon_int,
            timestamp=0,
            center_freq_khz=freq * 1000,            # MHz -> kHz to match Windows
            capability=cap,
            ie_bytes=bytes(ie),
        ))
    return results


if __name__ == "__main__":
    # Self-test on Linux: print BSSID + number of captured IE bytes.
    try:
        lst = get_raw_bss_list()
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"[ERROR] {exc}")
    if not lst:
        print("No BSS found (please trigger a Wi-Fi scan once and run again, "
              "e.g.: nmcli dev wifi rescan).")
    for b in lst:
        print(f"{b.bssid}  freq={b.center_freq_khz // 1000}MHz  "
              f"RSSI={b.rssi_dbm}dBm  cap=0x{b.capability:04x}  "
              f"IE={len(b.ie_bytes)} bytes")
