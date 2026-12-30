"""Launch an isolated admin browser through the existing SSH CONNECT proxy.

Only an expiring, one-use loopback URL is passed in browser process arguments,
never the actual panel path or an owner setup token.
"""

from __future__ import annotations

import http.server
import os
import platform
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit


class BrowserHandoff(http.server.ThreadingHTTPServer):
    """A one-use local redirect; no general-purpose HTTP forwarding."""

    daemon_threads = True

    def __init__(self, target: str, *, mtu_code: str | None = None) -> None:
        parsed = urlsplit(target)
        if (
            parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or any(ord(char) < 32 or ord(char) > 126 for char in target)
            or parsed.fragment
        ):
            raise ValueError("Expected an HTTPS panel URL without a setup token.")
        if mtu_code is not None:
            match = re.fullmatch(r"([1-9][0-9]{0,4})/([A-Za-z0-9_-]{43})", mtu_code)
            if match is None or int(match[1]) > 65535:
                raise ValueError("Invalid local MTU connection code.")
            # A fragment is never part of the HTTPS request. The panel consumes it
            # immediately into memory; the one-use loopback handoff hides it from argv.
            target += "#mtu-connect=" + mtu_code
        self.target = target
        self.path = "/" + secrets.token_urlsafe(24)
        self.used = threading.Event()
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), BrowserHandoffHandler)

    def handle_error(self, request: object, client_address: tuple[str, int]) -> None:
        # No traceback from a malformed local request should include request data.
        pass

    @property
    def authority(self) -> str:
        return f"127.0.0.1:{self.server_address[1]}"

    @property
    def url(self) -> str:
        return f"http://{self.authority}{self.path}"


class BrowserHandoffHandler(http.server.BaseHTTPRequestHandler):
    def setup(self) -> None:
        self.request.settimeout(5)
        super().setup()

    def log_message(self, format: str, *args: object) -> None:
        # Neither the original panel path nor the one-use handoff URL is logged.
        pass

    def do_GET(self) -> None:
        server = self.server
        assert isinstance(server, BrowserHandoff)
        with server.lock:
            if (
                self.headers.get("Host") != server.authority
                or self.path != server.path
                or server.used.is_set()
            ):
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            self.send_response(302)
            self.send_header("Location", server.target)
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            server.used.set()


def browser_flags(proxy: str, handoff: str, *, private_flag: str) -> list[str]:
    """Only localhost handoff traffic bypasses the destination-restricted proxy."""
    return [
        f"--proxy-server={proxy}",
        "--proxy-bypass-list=127.0.0.1",
        "--no-first-run",
        "--no-default-browser-check",
        private_flag,
        handoff,
    ]


def launch_browser(proxy: str, handoff: str) -> None:
    """Open Edge on Windows via WSL, or a Chromium-family browser on desktop Linux."""
    if os.environ.get("WSL_INTEROP") or "microsoft" in platform.release().lower():
        powershell = shutil.which("powershell.exe")
        if not powershell:
            raise OSError("Windows PowerShell is unavailable.")
        # Arguments here contain only our loopback proxy and temporary handoff URL.
        # Validate before constructing PowerShell literals; never pass the panel URL.
        for value in (proxy, handoff):
            parsed = urlsplit(value)
            if (
                parsed.scheme != "http" or parsed.hostname != "127.0.0.1"
                or parsed.port is None
                or not all(c.isascii() and (c.isalnum() or c in ":/.-_") for c in value)
            ):
                raise ValueError("Expected a local browser proxy and handoff.")
        flags = ", ".join(f"'{flag}'" for flag in browser_flags(proxy, handoff, private_flag="--inprivate"))
        script = (
            "$ErrorActionPreference = 'Stop'; "
            "$edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\\Edge\\Application\\msedge.exe'; "
            "if (!(Test-Path -LiteralPath $edge)) { "
            "$edge = Join-Path $env:ProgramFiles 'Microsoft\\Edge\\Application\\msedge.exe' }; "
            "if (!(Test-Path -LiteralPath $edge)) { exit 1 }; "
            "$profile = Join-Path $env:TEMP ('meridian-admin-' + [guid]::NewGuid().ToString()); "
            "$profileArg = '\"--user-data-dir=' + $profile + '\"'; "
            f"Start-Process -FilePath $edge -ArgumentList @($profileArg, {flags})"
        )
        subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=True, timeout=15,
        )
        return

    if platform.system() != "Linux" or not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        raise OSError("No supported desktop browser environment.")
    for name in ("microsoft-edge", "google-chrome", "chromium", "chromium-browser"):
        if executable := shutil.which(name):
            profile = tempfile.mkdtemp(prefix="meridian-admin-")
            private_flag = "--inprivate" if name == "microsoft-edge" else "--incognito"
            subprocess.Popen(
                [executable, f"--user-data-dir={profile}", *browser_flags(proxy, handoff, private_flag=private_flag)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return
    raise OSError("No supported desktop browser found.")


def open_admin_browser(target: str, proxy: str, *, timeout: float = 30.0, mtu_code: str | None = None) -> bool:
    """Try a local browser handoff, preserving the tunnel on failure."""
    try:
        with BrowserHandoff(target, mtu_code=mtu_code) as handoff:
            worker = threading.Thread(target=handoff.serve_forever, daemon=True)
            worker.start()
            try:
                launch_browser(proxy, handoff.url)
                return handoff.used.wait(timeout)
            finally:
                handoff.shutdown()
                worker.join(timeout=2)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False

