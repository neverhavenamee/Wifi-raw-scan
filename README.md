# WiFi Raw-Packet Scanner

A Python tool that scans **all Wi-Fi Access Points (APs)** within range and **manually parses every single byte** of the 802.11 management frames (Beacon / Probe Response) to determine:
SSID, BSSID (MAC), security & cipher suites, channel, band, PHY standard, BSS load, supported rates, and more. It comes with a **minimalist web interface** and detailed console outputs explaining how each piece of information is extracted from the packet's Information Elements (IEs).

---

## Quick Start

> All platforms open the **same interactive menu** (`launcher.py`) with 3 features:
> `1` Quick Scan · `2` Scan + View **Raw Bytes** (hex dump + TLV tree) ·
> `3` Launch **Web UI**

### Windows
1. Install **Python 3.10+** from <https://www.python.org/downloads/> — ensure you **check "Add Python to PATH"** during installation.
2. **Double-click `windows/run.bat`**.

The batch script checks for Python, and `launcher.py` handles the interactive menu.

### Linux / macOS — Run `run.sh`
```bash
chmod +x linux/run.sh      # Only needed the first time
./linux/run.sh
```
- **Linux**: Uses the **netlink/nl80211** backend (standard library only). The tool reads the system's **latest scan results**; if the list is empty, trigger a scan manually and run again:
  ```bash
  nmcli dev wifi rescan        # or:  sudo iw dev <iface> scan
  ```
- **macOS**: The menu, CLI, and Web UI work, but the **scanning backend** is not natively implemented yet (macOS does not use nl80211) → scanning features will report unsupported.

### Command Line (All Platforms)
```bash
python launcher.py        # Opens the interactive menu (use python3 on Linux/macOS)
# Or call specific features directly (see "Detailed Usage")
```

---

## System Requirements
| Component | Requirement |
|-----------|-------------|
| Operating System | **Windows** (`wlanapi.dll`) or **Linux** (netlink/nl80211) |
| Python | 3.10 or higher |
| Hardware | An active Wi-Fi adapter |
| Permissions | **No** Administrator/root required, **no** monitor mode required |

The core scanning modules (`windows/native_wifi.py` / `linux/linux_wifi.py`, `ie_parser.py`, `wifi_scanner.py`, `webapp.py`) **only use Python standard libraries**.

---

## Detailed Usage

### 1) Command Line Interface (CLI)
```powershell
python wifi_scanner.py                 # Summary table, sorted by signal strength (RSSI)
python wifi_scanner.py --sort channel  # Sort by channel
python wifi_scanner.py --sort ssid     # Sort by SSID name
python wifi_scanner.py --ssid FPT      # Filter APs containing "FPT" in SSID
python wifi_scanner.py --hex           # Hex dump of IEs + decoded TLV tree for each AP
python wifi_scanner.py --json          # Output JSON (including raw bytes + parsed elements)
python wifi_scanner.py --no-scan       # Use cached results from the last scan (faster)
```

### 2) Web Interface
```powershell
python webapp.py
```
Open a browser at: <http://127.0.0.1:8000> → Click **Rescan**, then click any AP to view its **raw IE bytes (hex dump)** and the decoded **TLV tree**. (Selecting the Web option from `launcher.py` will automatically open the browser for you).

---

## How It Works

```
windows/native_wifi.py (Win)  ┐
                              ├→ ie_parser.py        →  wifi_scanner.py / webapp.py
linux/linux_wifi.py (Linux)   ┘  (Decodes each byte)     (Displays: CLI / Web)
(Fetches RAW BYTES)
```
`wifi_scanner.py` automatically selects the backend based on the OS. **Both backends return the exact same raw IE byte block format**, allowing `ie_parser.py` to remain unchanged across platforms.

1. **Fetching Raw Bytes**
   - **Windows**: `WlanOpenHandle → WlanEnumInterfaces → WlanScan → WlanGetNetworkBssList`. Each AP is represented by a `WLAN_BSS_ENTRY`. The fields `ulIeOffset`/`ulIeSize` point exactly to the **entire block of Information Elements (IE) bytes**.
   - **Linux**: Generic netlink / **nl80211** `NL80211_CMD_GET_SCAN`. The attribute `NL80211_BSS_INFORMATION_ELEMENTS` contains this same **raw IE byte block**.
   - Both approaches **do not require monitor mode**.
2. **Decoding Bytes** — `ie_parser.py` iterates through the **TLV** (Tag–Length–Value) structure:
   ```python
   i = 0
   while i + 2 <= len(ie):
       tag    = ie[i]
       length = ie[i+1]
       value  = ie[i+2 : i+2+length]
       # ... process based on tag ...
       i += 2 + length
   ```

### Where is Each Piece of Information Located?
| Information | Source in 802.11 Packet | Extraction Method |
|-------------|-------------------------|-------------------|
| SSID | SSID Element — **ID 0** | byte[0]=0x00, byte[1]=len, followed by the name string |
| BSSID (MAC) | MAC header **Address 3** | `WLAN_BSS_ENTRY.dot11Bssid` (6 bytes) |
| Security/AKM | **RSN Element ID 48** + Privacy bit | Presence of RSN ⇒ WPA2/WPA3; AKM differentiates PSK/Enterprise/SAE |
| Cipher | RSN — Cipher Suite Selector | OUI 00-0F-AC + type: 04=CCMP, 02=TKIP |
| Channel | **DS Parameter Set — ID 3** | 1 byte = channel number (e.g., 0x2C = 44) |
| Band | Inferred from channel | ≤14 ⇒ 2.4GHz, ≤177 ⇒ 5GHz, otherwise 6GHz |
| PHY (n/ac/ax) | HT(45) / VHT(191) / HE(ext 35) | Presence of specific capability IEs |
| BSS Load | **BSS Load — ID 11** | 2 bytes StationCount + 1 byte Utilization |
| Rates | Supported(1) / Extended(50) Rates | Each byte × 0.5 = Mbps; bit 0x80 marks basic rates |
| RSSI | PHY Layer (outside frame body) | `WLAN_BSS_ENTRY.lRssi` (dBm) |

---

## Verifying Accuracy
- **WirelessNetView**: 	<https://www.nirsoft.net/utils/wireless_network_view.html>
- **System Commands**: `netsh wlan show networks mode=bssid` — The channel, authentication, and cipher should perfectly match the tool's output.

---

## Troubleshooting
| Issue | Solution |
|-------|----------|
| `run.bat`/`run.sh` reports *Python not found* | Install Python 3.10+ (Windows: check **Add Python to PATH**). |
| `run.sh: Permission denied` | Run `chmod +x linux/run.sh` then execute `./linux/run.sh`. |
| (Windows) `WlanGetNetworkBssList failed` / No APs found | Turn on Wi-Fi (disable Airplane mode). Try again after a few seconds. |
| (Linux) BSS list is empty | Trigger a scan: `nmcli dev wifi rescan` (or `sudo iw dev <iface> scan`) and run again. |
| (Linux) `Failed to get nl80211 family id` | Kernel/driver doesn't enable nl80211, or you're in a virtualized environment lacking Wi-Fi hardware. |
| `Wi-Fi interface not found` | The machine has no active Wi-Fi adapter, or the VM has no adapter attached. |
| Broken characters in terminal | Ensure terminal supports UTF-8 (Windows: use `run.bat` which executes `chcp 65001`, or use Windows Terminal). |
| Port 8000 is busy | Kill the process occupying the port, or change `PORT` in `webapp.py`. |

---

## Limitations
- Runs entirely on **Windows** (`wlanapi.dll`) and **Linux** (nl80211). **macOS** can launch the menu but lacks a native scanning backend.
- It only captures the **frame body** (Information Elements) via OS APIs. If you wish to capture the **entire frame** (MAC header, FCS, full frame data), you will need an adapter supporting **monitor mode** alongside Wireshark/Npcap.
- RSSI/signal strength is measured by the PHY layer and is not present within the frame body bytes.
- The Linux backend reads the system's **last cached scan results** (it does not actively trigger scans to avoid requiring elevated privileges).

---

## Ethical & Legal Considerations
This tool is designed purely for **reading publicly broadcasted information** (beacons) emitted voluntarily by APs, intended for **educational purposes and auditing your own networks**. Do not use it for malicious attacks, password cracking, or unauthorized network access.
