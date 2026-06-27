"""
ie_parser.py
============
CORE of the tool: manually parses **every single byte** of the Information Elements (IE) block
in the 802.11 Beacon / Probe Response frame body, WITHOUT using external parsing libraries.

Structure of an Information Element (IEEE 802.11-2020, §9.4.2):

    +--------+--------+------------------------+
    | Tag ID | Length |   Value (Length bytes) |
    | 1 byte | 1 byte |     Length bytes       |
    +--------+--------+------------------------+

The IEs are contiguous. Reading algorithm (TLV walk):
    i = 0
    while i + 2 <= len(ie):
        tag    = ie[i]
        length = ie[i+1]
        value  = ie[i+2 : i+2+length]
        i += 2 + length

From the value of each tag, we determine the specific AP information.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# IEEE 802.11 Lookup Tables
# ---------------------------------------------------------------------------

ELEMENT_NAMES = {
    0: "SSID", 1: "Supported Rates", 3: "DS Parameter Set",
    5: "TIM", 7: "Country", 11: "BSS Load", 32: "Power Constraint",
    33: "Power Capability", 35: "Power Capability/Other", 36: "Supported Channels",
    42: "ERP Information", 45: "HT Capabilities", 48: "RSN",
    50: "Extended Supported Rates", 61: "HT Operation", 70: "RM Enabled Cap",
    127: "Extended Capabilities", 191: "VHT Capabilities", 192: "VHT Operation",
    221: "Vendor Specific", 255: "Element Extension",
}

# OUI 00-0F-AC (IEEE 802.11i) — cipher suite selector
CIPHER_SUITES = {
    0: "Use group cipher", 1: "WEP-40", 2: "TKIP",
    4: "CCMP-128 (AES)", 5: "WEP-104",
    8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256",
}
# OUI 00-0F-AC — AKM (Authentication and Key Management) suite
AKM_SUITES = {
    1: "802.1X (Enterprise)", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK",
    5: "802.1X-SHA256", 6: "PSK-SHA256", 8: "SAE (WPA3)", 9: "FT-SAE",
    11: "Suite-B 802.1X", 12: "Suite-B-192", 18: "OWE",
}

# Element Extension (tag 255) — important sub-ids
EXT_ELEMENTS = {35: "HE Capabilities", 36: "HE Operation", 108: "EHT Capabilities"}


@dataclass
class Element:
    """An Information Element extracted from raw bytes."""
    id: int
    name: str
    length: int
    raw: bytes = field(repr=False)
    decoded: str = ""          # Human-readable interpretation

    @property
    def raw_hex(self) -> str:
        return self.raw.hex(" ")


# ---------------------------------------------------------------------------
# Decoders for each IE type — all operations directly on bytes
# ---------------------------------------------------------------------------

def _decode_rates(value: bytes) -> str:
    """Each byte = speed * 0.5 Mbps; high bit (0x80) marks basic rate."""
    rates = []
    for b in value:
        mbps = (b & 0x7F) * 0.5
        rates.append(f"{mbps:g}{'*' if b & 0x80 else ''}")
    return "Mbps: " + " ".join(rates) + "   (* = basic rate)"


def _decode_rsn(value: bytes) -> tuple[str, dict]:
    """
    Decodes RSN IE (tag 48) byte by byte:
      [0:2]  Version (LE)
      [2:6]  Group Cipher Suite  = OUI(3) + type(1)
      [6:8]  Pairwise Cipher Count (LE)
      ...    Pairwise Cipher Suite List (4 bytes each)
      ...    AKM Suite Count (LE) + AKM Suite List (4 bytes each)
    """
    info: dict = {}
    if len(value) < 2:
        return "RSN (missing bytes)", info
    p = 0
    version = int.from_bytes(value[p:p + 2], "little"); p += 2
    info["version"] = version

    def read_suite(off: int):
        oui = value[off:off + 3]
        stype = value[off + 3]
        return oui, stype

    group = "?"
    if len(value) >= p + 4:
        _, gt = read_suite(p); p += 4
        group = CIPHER_SUITES.get(gt, f"type {gt}")
        info["group_cipher"] = group

    pair = []
    if len(value) >= p + 2:
        n = int.from_bytes(value[p:p + 2], "little"); p += 2
        for _ in range(n):
            if len(value) >= p + 4:
                _, ct = read_suite(p); p += 4
                pair.append(CIPHER_SUITES.get(ct, f"type {ct}"))
    info["pairwise_ciphers"] = pair

    akm = []
    if len(value) >= p + 2:
        n = int.from_bytes(value[p:p + 2], "little"); p += 2
        for _ in range(n):
            if len(value) >= p + 4:
                _, at = read_suite(p); p += 4
                akm.append(AKM_SUITES.get(at, f"type {at}"))
    info["akm"] = akm

    txt = (f"v{version}; Group={group}; "
           f"Pairwise={','.join(pair) or '?'}; "
           f"AKM={','.join(akm) or '?'}")
    return txt, info


def _decode_bss_load(value: bytes) -> tuple[str, dict]:
    """BSS Load IE (tag 11): StaCount(2B LE) + ChannelUtil(1B) + AvailCap(2B LE)."""
    info: dict = {}
    if len(value) >= 5:
        sta = int.from_bytes(value[0:2], "little")
        util = value[2]
        cap = int.from_bytes(value[3:5], "little")
        info = {"stations": sta, "utilization_pct": round(util / 255 * 100),
                "avail_capacity": cap}
        return (f"Stations={sta}, ChannelUtil={info['utilization_pct']}%, "
                f"AvailCap={cap}"), info
    return "BSS Load (missing bytes)", info


def _decode_vendor(value: bytes) -> tuple[str, dict]:
    """
    Vendor Specific IE (tag 221): 3 bytes OUI + 1 byte type + custom data.
    Microsoft/WFA OUI 00-50-F2: type 1 = WPA (legacy), type 2 = WMM/QoS.
    """
    info: dict = {}
    if len(value) < 4:
        return "Vendor (missing bytes)", info
    oui = value[0:3]
    vtype = value[3]
    oui_str = "-".join("%02X" % b for b in oui)
    if oui == b"\x00\x50\xf2":
        if vtype == 1:
            info["wpa1"] = True
            return f"OUI {oui_str} type 1 = WPA (TKIP, legacy)", info
        if vtype == 2:
            return f"OUI {oui_str} type 2 = WMM/WME (QoS)", info
        return f"OUI {oui_str} (Microsoft) type {vtype}", info
    return f"OUI {oui_str} type {vtype}", info


def parse_information_elements(ie: bytes) -> list[Element]:
    """Iterates through TLV and returns a list of decoded Elements."""
    elements: list[Element] = []
    i = 0
    n = len(ie)
    while i + 2 <= n:
        tag = ie[i]
        length = ie[i + 1]
        value = ie[i + 2:i + 2 + length]
        if len(value) < length:           # Truncated block -> safe break
            break
        name = ELEMENT_NAMES.get(tag, f"Element {tag}")
        decoded = ""

        if tag == 0:                       # SSID
            decoded = value.decode("utf-8", "replace") or "<hidden>"
        elif tag in (1, 50):               # Supported / Extended rates
            decoded = _decode_rates(value)
        elif tag == 3 and value:           # DS Parameter Set -> channel
            decoded = f"Channel = {value[0]}"
        elif tag == 7 and len(value) >= 2:  # Country
            decoded = "Country = " + value[:2].decode("ascii", "replace")
        elif tag == 11:                    # BSS Load
            decoded, _ = _decode_bss_load(value)
        elif tag == 45:
            decoded = "Present => supports 802.11n (HT)"
        elif tag == 48:                    # RSN
            decoded, _ = _decode_rsn(value)
        elif tag == 191:
            decoded = "Present => supports 802.11ac (VHT)"
        elif tag == 221:                   # Vendor specific
            decoded, _ = _decode_vendor(value)
        elif tag == 255 and value:         # Element extension
            sub = value[0]
            decoded = EXT_ELEMENTS.get(sub, f"Ext sub-id {sub}")
            name = f"Ext: {EXT_ELEMENTS.get(sub, sub)}"

        elements.append(Element(tag, name, length, value, decoded))
        i += 2 + length
    return elements


def decode_capability(cap: int) -> dict:
    """Decodes 2 bytes Capability Information (bit-field)."""
    return {
        "ess": bool(cap & 0x0001),
        "ibss": bool(cap & 0x0002),
        "privacy": bool(cap & 0x0010),          # bit 4: encryption enabled
        "short_preamble": bool(cap & 0x0020),
        "spectrum_mgmt": bool(cap & 0x0100),
    }


# ---------------------------------------------------------------------------
# Combine everything into a final record for UI / CLI
# ---------------------------------------------------------------------------

def _channel_to_band(channel: int) -> str:
    if channel <= 0:
        return "?"
    if channel <= 14:
        return "2.4 GHz"
    if channel <= 177:
        return "5 GHz"
    return "6 GHz"


def _derive_security(elements: list[Element], cap_privacy: bool) -> dict:
    """Infers security scheme from decoded IEs."""
    rsn = next((e for e in elements if e.id == 48), None)
    wpa1 = any(e.id == 221 and "type 1 = WPA" in e.decoded for e in elements)

    if rsn is not None:
        _, info = _decode_rsn(rsn.raw)
        akm = info.get("akm", [])
        cipher = ",".join(info.get("pairwise_ciphers", [])) or info.get("group_cipher", "?")
        if any("SAE" in a for a in akm):
            scheme = "WPA3"
        elif any("Enterprise" in a or "802.1X" in a for a in akm):
            scheme = "WPA2-Enterprise"
        elif any("OWE" in a for a in akm):
            scheme = "OWE (Enhanced Open)"
        else:
            scheme = "WPA2-Personal (PSK)"
        return {"security": scheme, "cipher": cipher,
                "akm": ",".join(akm) or "?"}
    if wpa1:
        return {"security": "WPA (legacy)", "cipher": "TKIP", "akm": "PSK/802.1X"}
    if cap_privacy:
        return {"security": "WEP", "cipher": "WEP", "akm": "-"}
    return {"security": "Open", "cipher": "None", "akm": "-"}


def _derive_phy(elements: list[Element], fallback: str) -> str:
    ids = {e.id for e in elements}
    ext_subs = {e.raw[0] for e in elements if e.id == 255 and e.raw}
    if 108 in ext_subs:
        return "802.11be (Wi-Fi 7)"
    if 35 in ext_subs:
        return "802.11ax (Wi-Fi 6)"
    if 191 in ids:
        return "802.11ac (Wi-Fi 5)"
    if 45 in ids:
        return "802.11n (Wi-Fi 4)"
    return fallback


def summarize(raw) -> dict:
    """
    raw : native_wifi.RawBss
    return: Comprehensive dict record for UI/CLI, KEEPS raw bytes + elements.
    """
    elements = parse_information_elements(raw.ie_bytes)
    cap = decode_capability(raw.capability)

    ssid_el = next((e for e in elements if e.id == 0), None)
    ssid = (ssid_el.decoded if ssid_el else "") or "<hidden>"

    ch_el = next((e for e in elements if e.id == 3), None)
    channel = ch_el.raw[0] if (ch_el and ch_el.raw) else 0
    if channel == 0 and raw.center_freq_khz:
        # infer channel from center frequency if no DS Param
        mhz = raw.center_freq_khz // 1000
        if 2412 <= mhz <= 2484:
            channel = 1 + (mhz - 2412) // 5
        elif 5000 <= mhz <= 5900:
            channel = (mhz - 5000) // 5

    bssload = next((e for e in elements if e.id == 11), None)
    stations = utilization = None
    if bssload:
        _, info = _decode_bss_load(bssload.raw)
        stations = info.get("stations")
        utilization = info.get("utilization_pct")

    sec = _derive_security(elements, cap["privacy"])

    return {
        "ssid": ssid,
        "bssid": raw.bssid,
        "security": sec["security"],
        "cipher": sec["cipher"],
        "akm": sec["akm"],
        "channel": channel,
        "band": _channel_to_band(channel),
        "freq_mhz": round(raw.center_freq_khz / 1000) if raw.center_freq_khz else 0,
        "phy": _derive_phy(elements, raw.phy_type_name),
        "rssi_dbm": raw.rssi_dbm,
        "signal_pct": max(0, min(100, 2 * (raw.rssi_dbm + 100))),  # approximate
        "stations": stations,
        "utilization_pct": utilization,
        "beacon_period": raw.beacon_period,
        "privacy_bit": cap["privacy"],
        "capability": raw.capability,
        "ie_hex": raw.ie_bytes.hex(" "),
        "ie_len": len(raw.ie_bytes),
        "elements": [
            {"id": e.id, "name": e.name, "length": e.length,
             "raw_hex": e.raw_hex, "decoded": e.decoded}
            for e in elements
        ],
    }
