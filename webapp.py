from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import wifi_scanner

BASE = Path(__file__).resolve().parent
STATIC = BASE / "static"
HOST, PORT = "127.0.0.1", 8000


class Handler(BaseHTTPRequestHandler):
    server_version = "WifiRawScan/1.0"

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        if route == "/" or route == "/index.html":
            return self._serve_file(STATIC / "index.html")

        if route.startswith("/static/"):
            target = (STATIC / route[len("/static/"):]).resolve()
            if STATIC in target.parents and target.is_file():
                return self._serve_file(target)
            return self._send(404, b"not found", "text/plain")

        if route == "/api/scan":
            qs = parse_qs(parsed.query)
            trigger = qs.get("scan", ["1"])[0] != "0"
            try:
                records = wifi_scanner.scan(trigger_scan=trigger)
                records.sort(key=lambda r: r["rssi_dbm"], reverse=True)
                payload = json.dumps(
                    {"count": len(records), "networks": records},
                    ensure_ascii=False).encode("utf-8")
                return self._send(200, payload, "application/json; charset=utf-8")
            except Exception as exc:  # noqa: BLE001 - report error concisely for UI
                err = json.dumps({"error": str(exc)}).encode("utf-8")
                return self._send(500, err, "application/json; charset=utf-8")

        self._send(404, b"not found", "text/plain")

    def _serve_file(self, path: Path) -> None:
        if not path.is_file():
            return self._send(404, b"not found", "text/plain")
        ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        self._send(200, path.read_bytes(), ctype)

    def log_message(self, fmt, *args):  # reduce log noise
        return


def main() -> None:
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"WiFi Raw-Packet Scanner UI: http://{HOST}:{PORT}")
    print("Press Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
