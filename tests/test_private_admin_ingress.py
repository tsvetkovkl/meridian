"""The protected admin ingress cannot add a public listener or subscription location."""

from __future__ import annotations

import pytest

from meridian.provision.nginx_render import (
    ADMIN_TUNNEL_SOCKET,
    LEGACY_ADMIN_TUNNEL_SOCKET,
    render_nginx_http_config,
    render_nginx_ip_config,
    render_nginx_stream_config,
    render_private_admin_ingress,
)


@pytest.mark.parametrize("host", ["198.51.100.10", "panel.example.com"])
def test_private_ingress_uses_existing_certificate_and_unix_socket(host: str) -> None:
    private = render_private_admin_ingress(host, "admin-example", 3000)
    assert f"listen unix:{ADMIN_TUNNEL_SOCKET} ssl;" in private
    assert LEGACY_ADMIN_TUNNEL_SOCKET not in private
    assert private.count("listen ") == 1
    assert f"server_name {host};" in private
    assert "ssl_certificate " in private and "ssl_certificate_key " in private
    assert "location /admin-example/" in private
    assert "proxy_pass http://127.0.0.1:3000/;" in private
    assert "proxy_set_header Host $host;" in private
    assert "access_log off;" in private
    assert "error_log /dev/null emerg;" in private
    assert "return 404;" in private
    assert "/sub/" not in private
    assert "include " not in private


@pytest.mark.parametrize("domain", [False, True])
def test_public_routes_remain_and_private_ingress_is_separate(domain: bool) -> None:
    if domain:
        host = "panel.example.com"
        config = render_nginx_http_config(host, 8443, "", 0, "admin-example", 3000, "pages-example")
    else:
        host = "198.51.100.10"
        config = render_nginx_ip_config(host, 8443, "admin-example", 3000, "pages-example")
    private = render_private_admin_ingress(host, "admin-example", 3000)
    assert config.endswith(private)
    public = config.removesuffix(private)
    assert ADMIN_TUNNEL_SOCKET not in public
    assert LEGACY_ADMIN_TUNNEL_SOCKET not in public
    assert "location /admin-example/" in public
    assert "location /pages-example/sub/" in public
    assert "location /pages-example/" in public
    assert "listen 127.0.0.1:8443 ssl;" in public
    assert "listen 80;" in public
    stream = render_nginx_stream_config("www.example.com", 12345, 8443, host)
    assert ADMIN_TUNNEL_SOCKET not in stream
    assert LEGACY_ADMIN_TUNNEL_SOCKET not in stream


@pytest.mark.parametrize("domain", [False, True])
def test_private_only_keeps_only_agent_routes_public(domain: bool) -> None:
    from meridian.core.agent_http import AGENT_HTTP_SURFACE

    host = "panel.example.com" if domain else "198.51.100.10"
    if domain:
        config = render_nginx_http_config(
            host, 8443, "", 0, "admin-example", 3000, "pages-example", private_admin_only=True
        )
    else:
        config = render_nginx_ip_config(
            host, 8443, "admin-example", 3000, "pages-example", private_admin_only=True
        )
    private = render_private_admin_ingress(host, "admin-example", 3000)
    assert config.endswith(private)
    assert LEGACY_ADMIN_TUNNEL_SOCKET not in config
    public = config.removesuffix(private)
    assert "location ^~ /admin-example/ { return 404; }" in public
    assert "location = /admin-example { return 404; }" in public
    assert "proxy_pass http://127.0.0.1:3000/;" not in public
    assert "proxy_pass http://127.0.0.1:3000/;" in private
    for endpoint in AGENT_HTTP_SURFACE.endpoints:
        if endpoint.path == "blobs/{sha256}":
            assert "location ^~ /admin-example/agent/v1/blobs/" in public
            assert "proxy_pass http://127.0.0.1:3000/agent/v1/blobs/;" in public
        else:
            assert f"location = /admin-example/agent/v1/{endpoint.path} " in public
            assert f"proxy_pass http://127.0.0.1:3000/agent/v1/{endpoint.path};" in public
    assert "location /pages-example/sub/" in public
    assert "location /pages-example/" in public
    assert "listen 80;" in public
