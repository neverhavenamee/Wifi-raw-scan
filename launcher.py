"""
launcher.py
===========
Interactive launcher (menu) for WiFi Raw-Packet Scanner.

Quickest way to use: double click `windows/run.bat` (Windows).
Or run directly:  python launcher.py

Menu allows:
  1) Quick Scan — print a table of APs to the screen
  2) Scan + view raw bytes (hex dump + TLV tree)
  3) Open Web UI (automatically opens browser)
  0) Exit
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
import webbrowser

# Enable UTF-8 encoding on Windows console
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

BASE = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE)
PY = sys.executable                      # the currently running Python interpreter
WEB_URL = "http://127.0.0.1:8000"


def banner() -> None:
    print("=" * 60)
    print("        WiFi Raw-Packet Scanner  —  Launcher")
    print("  Scan & parse raw 802.11 (Windows Native Wifi API)")
    print("=" * 60)


def check_platform() -> None:
    sysname = platform.system()
    if sysname == "Windows":
        return
    if sysname == "Linux":
        print("\n[Linux] Using netlink/nl80211 backend. Reading the last scan results;"
              "\n        if empty, please trigger a scan manually (e.g., nmcli dev wifi rescan).\n")
        return
    print(f"\n[WARNING] OS '{sysname}' is not supported — Windows and Linux only.\n")


def run_cli(extra: list[str]) -> None:
    print()
    subprocess.run([PY, "wifi_scanner.py", *extra])


def run_web() -> None:
    print(f"\nStarting Web UI at {WEB_URL} ...")
    print("Browser will open automatically. Press Ctrl+C in this window to stop and return to the menu.\n")
    try:
        proc = subprocess.Popen([PY, "webapp.py"])
        # Wait for the server to be ready before opening the browser
        _wait_port("127.0.0.1", 8000, timeout=8)
        webbrowser.open(WEB_URL)
        proc.wait()
    except KeyboardInterrupt:
        print("\nStopping server...")
    finally:
        try:
            proc.terminate()
        except Exception:
            pass


def _wait_port(host: str, port: int, timeout: float = 8.0) -> None:
    import socket
    import time
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.4)
            if s.connect_ex((host, port)) == 0:
                return
        time.sleep(0.3)


def _open_file(path: str) -> None:
    """Opens a file with the default application, cross-platform."""
    try:
        if platform.system() == "Windows":
            os.startfile(path)           # type: ignore[attr-defined]
        elif platform.system() == "Darwin":
            subprocess.run(["open", path])
        else:
            subprocess.run(["xdg-open", path])
    except Exception as exc:  # noqa: BLE001
        print(f"(Could not auto-open file: {exc}. Please open manually: {path})")


MENU = """
Select an option:
  1) Quick Scan           — table of APs (sorted by signal)
  2) Scan + raw bytes     — hex dump + TLV tree of each AP
  3) Launch Web UI        — http://127.0.0.1:8000
  0) Exit
"""


def main() -> None:
    banner()
    check_platform()
    while True:
        print(MENU)
        choice = input("Enter your choice [0-3]: ").strip()
        if choice == "1":
            run_cli(["--sort", "rssi"])
        elif choice == "2":
            run_cli(["--hex"])
        elif choice == "3":
            run_web()
        elif choice in ("0", "q", "quit", "exit"):
            print("Goodbye!")
            return
        else:
            print("Invalid choice, please try again.")
        input("\n(Press Enter to return to menu)")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nExited.")
