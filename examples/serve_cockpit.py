"""Serve the Phase 0 Cockpit without exposing the repository file tree."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


class CockpitHandler(SimpleHTTPRequestHandler):
    """Serve only the Cockpit HTML and map the root URL to it."""

    def _allow_cockpit_path(self) -> bool:
        path = urlsplit(self.path).path
        if path in {"", "/"}:
            self.path = "/phase0-cockpit.html"
            return True
        if path == "/phase0-cockpit.html":
            return True
        self.send_error(404, "Cockpit file not found")
        return False

    def do_GET(self) -> None:
        if self._allow_cockpit_path():
            super().do_GET()

    def do_HEAD(self) -> None:
        if self._allow_cockpit_path():
            super().do_HEAD()

    def list_directory(self, path):
        self.send_error(404, "Directory listing is disabled")
        return None

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        )
        super().end_headers()

    def log_message(self, format, *args) -> None:
        return


def create_server(host: str, port: int) -> ThreadingHTTPServer:
    handler = partial(CockpitHandler, directory=str(DOCS))
    return ThreadingHTTPServer((host, port), handler)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()

    server = create_server(args.host, args.port)
    print(f"Obveri Cockpit: http://{args.host}:{server.server_address[1]}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
