#!/usr/bin/env bash
# ============================================================
#  WiFi Raw-Packet Scanner - launcher (Linux/macOS)
#  Run:  ./linux/run.sh     (if Permission denied: chmod +x linux/run.sh)
# ============================================================
set -euo pipefail

# Go to the root directory
cd "$(dirname "$0")/.."

# --- Find Python ---
if command -v python3 >/dev/null 2>&1; then
    PY=python3
elif command -v python >/dev/null 2>&1; then
    PY=python
else
    echo
    echo "[ERROR] Python not found."
    echo "      Install Python 3.10+ :"
    echo "        Ubuntu/Debian : sudo apt install python3"
    echo "        Fedora        : sudo dnf install python3"
    echo "        macOS (brew)  : brew install python"
    echo
    exit 1
fi

# --- Gentle reminder for Linux environment ---
if [ "$(uname -s)" = "Linux" ]; then
    echo "[Linux] netlink/nl80211 backend. If the list is empty, scan once:"
    echo "        nmcli dev wifi rescan   (or: sudo iw dev <iface> scan)"
fi

# --- Run interactive menu ---
exec "$PY" launcher.py
