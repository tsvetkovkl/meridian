"""The opt-in Reality XHTTP transport stays intact through client delivery."""

from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from meridian.control.formats.capabilities import supported_endpoints
from meridian.control.formats.links import share_uri
from meridian.control.formats.mihomo import mihomo_proxy
from meridian.control.formats.xray_json import xray_outbound
from meridian.control.models import ClientEndpoint

_UUID = "11111111-1111-4111-8111-111111111111"


def _endpoint(*, xhttp: bool) -> ClientEndpoint:
    return ClientEndpoint(
        remark="Smart routing",
        protocol="reality",
        address="198.51.100.10",
        port=443,
        position=0,
        fingerprint="chrome",
        reality_sni="www.example.com",
        reality_public_key=base64.urlsafe_b64encode(b"\x22" * 32).rstrip(b"=").decode(),
        reality_short_id="0123456789abcdef",
        reality_xhttp=xhttp,
        path="/private/path" if xhttp else "",
    )


def test_reality_xhttp_delivery_keeps_security_path_and_keys_without_vision() -> None:
    endpoint = _endpoint(xhttp=True)
    legacy = _endpoint(xhttp=False)

    query = parse_qs(urlsplit(share_uri(endpoint, _UUID)).query)
    assert query["type"] == ["xhttp"]
    assert query["security"] == ["reality"]
    assert query["mode"] == ["packet-up"]
    assert query["path"] == ["/private/path"]
    assert query["pbk"] == [endpoint.reality_public_key]
    assert query["sid"] == [endpoint.reality_short_id]
    assert "flow" not in query

    outbound = xray_outbound(endpoint, _UUID)
    stream = outbound["streamSettings"]
    assert stream["security"] == "reality"
    assert stream["network"] == "xhttp"
    assert stream["xhttpSettings"] == {"mode": "packet-up", "path": "/private/path"}
    assert "tcpSettings" not in stream
    assert stream["realitySettings"] == xray_outbound(legacy, _UUID)["streamSettings"]["realitySettings"]
    assert outbound["settings"]["vnext"][0]["users"][0]["flow"] == ""

    proxy = mihomo_proxy(endpoint, _UUID)
    assert proxy["network"] == "xhttp"
    assert proxy["tls"] is True
    assert proxy["servername"] == endpoint.reality_sni
    assert proxy["reality-opts"] == mihomo_proxy(legacy, _UUID)["reality-opts"]
    assert proxy["xhttp-opts"] == {"mode": "packet-up", "path": "/private/path"}
    assert "flow" not in proxy

    assert "reality_xhttp" not in legacy.model_dump()
    assert "flow=xtls-rprx-vision" in share_uri(legacy, _UUID)
    assert xray_outbound(legacy, _UUID)["streamSettings"]["network"] == "tcp"
    assert mihomo_proxy(legacy, _UUID)["flow"] == "xtls-rprx-vision"


def test_reality_xhttp_is_omitted_from_formats_without_xhttp_support() -> None:
    endpoint = _endpoint(xhttp=True)
    legacy = _endpoint(xhttp=False)
    assert supported_endpoints([endpoint, legacy], "stash") == [legacy]
    assert supported_endpoints([endpoint, legacy], "singbox") == [legacy]
    assert supported_endpoints([endpoint, legacy], "mihomo") == [endpoint, legacy]
    assert supported_endpoints([endpoint, legacy], "xray-json") == [endpoint, legacy]
    assert supported_endpoints([endpoint, legacy], "base64") == [endpoint, legacy]


@pytest.mark.parametrize(
    "changes", [{"path": ""}, {"path": "../escape"}, {"protocol": "xhttp"}, {"host": "example.com"}]
)
def test_reality_xhttp_endpoint_refuses_incompatible_fields(changes: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        ClientEndpoint.model_validate(_endpoint(xhttp=True).model_dump() | changes)


def test_reality_xhttp_outbound_passes_pinned_xray_validation(xray_binary: Path, tmp_path: Path) -> None:
    config = {
        "inbounds": [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}],
        "outbounds": [xray_outbound(_endpoint(xhttp=True), _UUID)],
    }
    config_path = tmp_path / "client.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    result = subprocess.run(
        [str(xray_binary), "run", "-test", "-c", str(config_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_reality_xhttp_proxy_passes_mihomo_validation(tmp_path: Path) -> None:
    binary = os.environ.get("MERIDIAN_TEST_MIHOMO")
    if not binary:
        pytest.skip("set MERIDIAN_TEST_MIHOMO to validate Reality XHTTP with the client's own engine")
    proxy = mihomo_proxy(_endpoint(xhttp=True), _UUID)
    cfg = {
        "mode": "rule",
        "proxies": [proxy],
        "rules": [f"MATCH,{proxy['name']}"],
    }
    path = tmp_path / "mihomo.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    result = subprocess.run(
        [str(Path(binary).resolve()), "-t", "-d", str(tmp_path), "-f", str(path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
