"""A loopback CONNECT proxy over verified SSH, preserving the original panel TLS origin."""

from __future__ import annotations

import contextlib
import os
import select
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

from meridian import config
from meridian.cluster import PanelConfig
from meridian.provision.nginx_render import ADMIN_TUNNEL_PROTECTED_SOCKET, ADMIN_TUNNEL_SOCKET


def panel_authority(url: str) -> str:
    """Restrict the browser proxy to the saved HTTPS panel host and port."""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("The SSH panel tunnel requires a saved HTTPS panel URL.")
    host = parsed.hostname
    return f"{'[' + host + ']' if ':' in host else host}:{parsed.port or 443}"


def ssh_tunnel_args(panel: PanelConfig, local_socket: Path, *, protected: bool = False) -> list[str]:
    """Use a dedicated foreground key-authenticated session; do not reuse an existing SSH master."""
    if not panel.server_ip or panel.ssh_user.startswith("-"):
        raise ValueError("The SSH panel tunnel requires a saved remote panel server.")
    args = [
        "ssh", "-N", "-T", "-a", "-x", "-S", "none",
        "-o", "ControlMaster=no", "-o", "ControlPersist=no",
        "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3",
        "-o", "PermitLocalCommand=no",
        "-p", str(panel.ssh_port),
    ]
    if config.MERIDIAN_SSH_KEY_FILE.is_file():
        args += ["-i", str(config.MERIDIAN_SSH_KEY_FILE)]
    remote_socket = ADMIN_TUNNEL_PROTECTED_SOCKET if protected else ADMIN_TUNNEL_SOCKET
    return [*args, "-L", f"{local_socket}:{remote_socket}", f"{panel.ssh_user}@{panel.server_ip}"]


class PanelProxy(socketserver.ThreadingTCPServer):
    """One local CONNECT destination, not a general-purpose HTTP proxy."""

    daemon_threads = True

    def __init__(self, authority: str, socket_path: Path) -> None:
        self.authority = authority.casefold()
        self.socket_path = socket_path
        super().__init__(("127.0.0.1", 0), PanelProxyHandler)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def handle_error(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        # The proxy never records requests, paths or authentication information.
        pass


class PanelProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        client: socket.socket = self.request
        server: PanelProxy = self.server  # type: ignore[assignment]
        client.settimeout(5)
        try:
            data = bytearray()
            while b"\r\n\r\n" not in data:
                chunk = client.recv(4096)
                if not chunk:
                    return
                data.extend(chunk)
                if len(data) > 16384:
                    return
            headers, remainder = bytes(data).split(b"\r\n\r\n", 1)
            request_line = headers.split(b"\r\n", 1)[0].decode("ascii").split()
            if (
                len(request_line) != 3
                or request_line[0] != "CONNECT"
                or request_line[1].casefold() != server.authority
                or request_line[2] not in ("HTTP/1.0", "HTTP/1.1")
            ):
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                return
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as backend:
                backend.settimeout(8)
                try:
                    backend.connect(str(server.socket_path))
                except OSError:
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    return
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if remainder:
                    backend.sendall(remainder)
                client.settimeout(15)
                backend.settimeout(15)
                relay_bytes(client, backend)
        except (OSError, UnicodeError):
            return


def relay_bytes(first: socket.socket, second: socket.socket) -> None:
    """Forward opaque TLS bytes in both directions, keeping TCP half-close semantics."""
    active = [first, second]
    while active:
        readable, _, _ = select.select(active, [], [], 300)
        if not readable:
            return
        for source in readable:
            target = second if source is first else first
            chunk = source.recv(65536)
            if chunk:
                target.sendall(chunk)
            else:
                active.remove(source)
                with contextlib.suppress(OSError):
                    target.shutdown(socket.SHUT_WR)


@contextlib.contextmanager
def open_panel_tunnel(panel: PanelConfig) -> Iterator[tuple[str, subprocess.Popen[bytes]]]:
    """Keep the SSH child and local proxy alive only within the caller's context."""
    authority = panel_authority(panel.url)
    with tempfile.TemporaryDirectory(prefix="meridian-panel-") as temp:
        local_socket = Path(temp) / "t.sock"
        process = subprocess.Popen(
            ssh_tunnel_args(
                panel, local_socket, protected=os.environ.get("MERIDIAN_ADMIN_PROTECTED_SOCKET") == "1",
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 15
            while not local_socket.is_socket():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise OSError("Could not establish the SSH panel tunnel; check the saved SSH key and host.")
                time.sleep(0.1)
            with PanelProxy(authority, local_socket) as proxy:
                worker = threading.Thread(target=proxy.serve_forever, daemon=True)
                worker.start()
                try:
                    yield proxy.url, process
                finally:
                    proxy.shutdown()
                    worker.join(timeout=2)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
