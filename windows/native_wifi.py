"""
native_wifi.py
==============
Windows Native Wifi API (wlanapi.dll) access layer using ctypes

Goal: fetch the raw bytes of the 802.11 management frame body
(Beacon / Probe Response) for each captured AP, allowing the ie_parser.py module
to parse each byte manually.

Why Native Wifi API instead of monitor-mode sniffing?
- Most Wi-Fi cards on Windows (e.g. Intel AC 9462) DO NOT support monitor mode,
  thus cannot capture full 802.11 frames via Npcap.
- However, the driver retains the EXACT Information Elements block of the beacon/
  probe-response it receives. The WlanGetNetworkBssList() function returns a
  WLAN_BSS_ENTRY structure, where:
      ulIeOffset / ulIeSize  -> points to the raw IE byte block (which is the frame body
                                after 12 fixed bytes: timestamp, beacon interval,
                                capability).
      usCapabilityInformation-> 2 bytes raw Capability Information.
      dot11Bssid             -> 6 bytes MAC address (BSSID) from MAC header.
  => We can obtain the raw packet bytes without monitor mode.

Reference: Microsoft Docs - Native Wifi, l2_def.h / wlanapi.h
"""

from __future__ import annotations

import ctypes
import time
from ctypes import wintypes as w
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# C Structures for Native Wifi API
# ---------------------------------------------------------------------------

CLIENT_VERSION_VISTA = 2          # dwClientVersion = 2 (Vista and later)
DOT11_BSS_TYPE_ANY = 3            # fetch all BSS types (infrastructure + adhoc)

# PHY Code (DOT11_PHY_TYPE) -> 802.11 standard (used for quick display; exact
# standard is verified via HT/VHT/HE IEs in ie_parser).
PHY_TYPE = {
    1: "FHSS", 2: "DSSS", 3: "IR",
    4: "802.11a/g (OFDM)", 5: "802.11b (HRDSSS)",
    6: "802.11g (ERP)", 7: "802.11n (HT)",
    8: "802.11ac (VHT)", 10: "802.11ax (HE)",
    11: "802.11be (EHT)",
}


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", w.DWORD),
        ("Data2", w.WORD),
        ("Data3", w.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [
        ("uSSIDLength", w.ULONG),
        ("ucSSID", ctypes.c_ubyte * 32),
    ]


class WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [
        ("uRateSetLength", w.ULONG),
        ("usRateSet", ctypes.c_ushort * 126),
    ]


class WLAN_BSS_ENTRY(ctypes.Structure):
    """An AP/BSS. Layout verified directly on real machine."""
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("uPhyId", w.ULONG),
        ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11BssType", ctypes.c_int),
        ("dot11BssPhyType", ctypes.c_int),
        ("lRssi", ctypes.c_long),
        ("uLinkQuality", w.ULONG),
        ("bInRegDomain", ctypes.c_ubyte),
        ("usBeaconPeriod", ctypes.c_ushort),
        ("ullTimestamp", ctypes.c_ulonglong),
        ("ullHostTimestamp", ctypes.c_ulonglong),
        ("usCapabilityInformation", ctypes.c_ushort),
        ("ulChCenterFrequency", w.ULONG),
        ("wlanRateSet", WLAN_RATE_SET),
        ("ulIeOffset", w.ULONG),     # offset (bytes) to IE block from struct start
        ("ulIeSize", w.ULONG),       # length of IE block (bytes)
    ]


class WLAN_BSS_LIST(ctypes.Structure):
    _fields_ = [
        ("dwTotalSize", w.DWORD),
        ("dwNumberOfItems", w.DWORD),
        ("wlanBssEntries", WLAN_BSS_ENTRY * 1),   # flexible array
    ]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", w.WCHAR * 256),
        ("isState", ctypes.c_int),
    ]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", w.DWORD),
        ("dwIndex", w.DWORD),
        ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),
    ]


# ---------------------------------------------------------------------------
# Raw results returned to parser layer
# ---------------------------------------------------------------------------

@dataclass
class RawBss:
    """RAW data of an AP — IE not parsed yet (ie_parser handles that)."""
    bssid: str                       # "aa:bb:cc:dd:ee:ff"
    phy_type_id: int                 # DOT11_PHY_TYPE
    phy_type_name: str
    rssi_dbm: int                    # signal strength (dBm), measured by PHY
    link_quality: int                # 0..100
    beacon_period: int               # TU units (1024 us)
    timestamp: int                   # AP's TSF counter
    center_freq_khz: int
    capability: int                  # 2 bytes raw Capability Information
    ie_bytes: bytes = field(repr=False)   # RAW IE BYTE BLOCK — heart of the tool


def _check(rc: int, fn: str) -> None:
    if rc != 0:
        raise OSError(f"{fn} failed, Win32 error code = {rc}")


def get_raw_bss_list(trigger_scan: bool = True,
                     scan_wait: float = 4.0) -> list[RawBss]:
    """
    Opens handle to WLAN service, (optionally) requests a new scan, reads BSS list
    and returns raw bytes for each AP.

    trigger_scan : call WlanScan to refresh list (more accurate but takes
                   a few seconds). If False, uses latest OS cached results.
    scan_wait    : seconds to wait after requesting scan.
    """
    wlan = ctypes.windll.wlanapi
    neg = w.DWORD()
    handle = w.HANDLE()
    _check(wlan.WlanOpenHandle(CLIENT_VERSION_VISTA, None,
                               ctypes.byref(neg), ctypes.byref(handle)),
           "WlanOpenHandle")

    try:
        p_if_list = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
        _check(wlan.WlanEnumInterfaces(handle, None, ctypes.byref(p_if_list)),
               "WlanEnumInterfaces")
        if_list = p_if_list.contents
        if if_list.dwNumberOfItems == 0:
            wlan.WlanFreeMemory(p_if_list)
            raise RuntimeError("No Wi-Fi interface found on this system.")

        guid = if_list.InterfaceInfo[0].InterfaceGuid

        if trigger_scan:
            # WlanScan requests driver to actively scan (send Probe Request) +
            # listen to Beacons. Results are async so we wait briefly.
            try:
                wlan.WlanScan(handle, ctypes.byref(guid), None, None, None)
                time.sleep(scan_wait)
            except OSError:
                pass  # still have cached scan data to use

        p_bss = ctypes.POINTER(WLAN_BSS_LIST)()
        _check(wlan.WlanGetNetworkBssList(
                    handle, ctypes.byref(guid),
                    None,                       # any SSID
                    DOT11_BSS_TYPE_ANY,
                    False,                      # bSecurityEnabled (skip filter)
                    None,
                    ctypes.byref(p_bss)),
               "WlanGetNetworkBssList")

        results: list[RawBss] = []
        bss_list = p_bss.contents
        base = ctypes.addressof(bss_list.wlanBssEntries)
        stride = ctypes.sizeof(WLAN_BSS_ENTRY)

        for i in range(bss_list.dwNumberOfItems):
            e = WLAN_BSS_ENTRY.from_address(base + i * stride)
            # Fetch EXACT IE byte block: pointer = entry address + ulIeOffset
            ie = ctypes.string_at(ctypes.addressof(e) + e.ulIeOffset, e.ulIeSize)
            bssid = ":".join("%02x" % b for b in e.dot11Bssid)
            results.append(RawBss(
                bssid=bssid,
                phy_type_id=e.dot11BssPhyType,
                phy_type_name=PHY_TYPE.get(e.dot11BssPhyType, f"PHY#{e.dot11BssPhyType}"),
                rssi_dbm=e.lRssi,
                link_quality=e.uLinkQuality,
                beacon_period=e.usBeaconPeriod,
                timestamp=e.ullTimestamp,
                center_freq_khz=e.ulChCenterFrequency,
                capability=e.usCapabilityInformation,
                ie_bytes=ie,
            ))

        wlan.WlanFreeMemory(p_bss)
        wlan.WlanFreeMemory(p_if_list)
        return results
    finally:
        wlan.WlanCloseHandle(handle, None)


if __name__ == "__main__":
    # Quick test: print BSSID + number of captured IE bytes.
    for bss in get_raw_bss_list(trigger_scan=False):
        print(f"{bss.bssid}  {bss.phy_type_name:18s}  "
              f"RSSI={bss.rssi_dbm:4d} dBm  cap=0x{bss.capability:04x}  "
              f"IE={len(bss.ie_bytes)} bytes")
