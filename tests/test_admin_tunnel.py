"""The private panel proxy preserves TLS bytes and permits exactly one origin."""
from __future__ import annotations

import socket
import threading
from pathlib import Path

import pytest

from meridian.admin_tunnel import PanelProxy, panel_authority, ssh_tunnel_args
from meridian.cluster import PanelConfig


@pytest.mark.parametrize("url,expected", [
    ("https://panel.example.test/secret/", "panel.example.test:443"),
    ("https://panel.example.test:8443/secret", "panel.example.test:8443"),
    ("https://[2001:db8::1]/secret", "[2001:db8::1]:443"),
])
def test_panel_authority(url: str, expected: str) -> None:
    assert panel_authority(url) == expected


@pytest.mark.parametrize("url", ["http://panel.example.test/", "https:///secret", "https://user@panel.example.test/"])
def test_invalid_authority(url: str) -> None:
    with pytest.raises(ValueError):
        panel_authority(url)


def test_ssh_arguments(tmp_path: Path) -> None:
    panel = PanelConfig(url="https://panel.example.test/", server_ip="192.0.2.1", ssh_user="root", ssh_port=2222)
    args = ssh_tunnel_args(panel, tmp_path / "t.sock")
    assert args[-1] == "root@192.0.2.1"
    assert f"{tmp_path / 't.sock'}:/run/meridian-admin/panel.sock" in args
    assert not any(arg.endswith(":/run/meridian-admin.sock") for arg in args)
    assert "StrictHostKeyChecking=yes" in args
    assert "ExitOnForwardFailure=yes" in args


def test_protected_tunnel_refuses_non_root_login(tmp_path: Path) -> None:
    panel = PanelConfig(url="https://panel.example.test/", server_ip="192.0.2.1", ssh_user="admin")
    with pytest.raises(ValueError, match="root SSH login"):
        ssh_tunnel_args(panel, tmp_path / "t.sock")


def _exchange(proxy: PanelProxy, request: bytes) -> bytes:
    with socket.create_connection(proxy.server_address, timeout=3) as conn:
        conn.sendall(request)
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = conn.recv(4096)
            if not chunk:
                break
            response += chunk
        return response


@pytest.mark.parametrize("payload", [
    b"CONNECT other.example.test:443 HTTP/1.1\r\n\r\n",
    b"CONNECT panel.example.test:80 HTTP/1.1\r\n\r\n",
    b"GET https://panel.example.test/ HTTP/1.1\r\n\r\n",
])
def test_proxy_rejects_other_requests(tmp_path: Path, payload: bytes) -> None:
    with PanelProxy("panel.example.test:443", tmp_path / "missing.sock") as proxy:
        worker = threading.Thread(target=proxy.serve_forever)
        worker.start()
        try:
            assert _exchange(proxy, payload).startswith(b"HTTP/1.1 403")
            assert _exchange(proxy, b"CONNECT panel.example.test:443 HTTP/1.1\r\n\r\n").startswith(b"HTTP/1.1 502")
        finally:
            proxy.shutdown()
            worker.join(timeout=3)


def test_proxy_forwards_opaque_bytes(tmp_path: Path) -> None:
    path = tmp_path / "backend.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(3)
        with PanelProxy("panel.example.test:443", path) as proxy:
            worker = threading.Thread(target=proxy.serve_forever)
            worker.start()
            try:
                with socket.create_connection(proxy.server_address, timeout=3) as conn:
                    conn.sendall(b"CONNECT panel.example.test:443 HTTP/1.1\r\n\r\n")
                    backend, _ = listener.accept()
                    with backend, conn.makefile("rb") as reader:
                        backend.settimeout(3)
                        assert reader.readline() == b"HTTP/1.1 200 Connection Established\r\n"
                        assert reader.readline() == b"\r\n"
                        conn.sendall(b"opaque-client-tls")
                        assert backend.recv(1024) == b"opaque-client-tls"
                        backend.sendall(b"opaque-server-tls")
                        assert reader.read(len(b"opaque-server-tls")) == b"opaque-server-tls"
            finally:
                proxy.shutdown()
                worker.join(timeout=3)
