"""The CLI can use the private admin tunnel without altering other HTTP clients."""

from unittest.mock import Mock

import pytest

from meridian.control.client import ControlClient, ControlServiceError


@pytest.mark.parametrize("value", [
    "https://127.0.0.1:12345", "http://192.0.2.1:12345",
    "http://127.0.0.1", "http://127.0.0.1:99999",
    "http://user:pass@127.0.0.1:12345", "http://127.0.0.1:12345/path",
])
def test_invalid_admin_proxy_fails_before_http_client(monkeypatch, value: str) -> None:
    monkeypatch.setenv("MERIDIAN_ADMIN_PROXY", value)
    factory = Mock()
    monkeypatch.setattr("meridian.control.client.httpx.Client", factory)
    with pytest.raises(ControlServiceError, match="Invalid MERIDIAN_ADMIN_PROXY"):
        ControlClient("https://panel.example.test/private", "token")
    factory.assert_not_called()


@pytest.mark.parametrize("env,explicit,expected", [
    (None, None, None),
    ("http://127.0.0.1:12345", None, "http://127.0.0.1:12345"),
    ("http://127.0.0.1:12345", "http://127.0.0.1:23456", "http://127.0.0.1:23456"),
])
def test_admin_proxy_configuration(monkeypatch, env: str | None, explicit: str | None, expected: str | None) -> None:
    monkeypatch.delenv("MERIDIAN_ADMIN_PROXY", raising=False)
    if env:
        monkeypatch.setenv("MERIDIAN_ADMIN_PROXY", env)
    factory = Mock()
    monkeypatch.setattr("meridian.control.client.httpx.Client", factory)
    with ControlClient("https://panel.example.test/private", "token", proxy=explicit):
        pass
    factory.assert_called_once()
    kwargs = factory.call_args.kwargs
    assert kwargs["proxy"] == expected
    assert kwargs["trust_env"] is (expected is None)
    assert kwargs["verify"] is True
    assert kwargs["base_url"] == "https://panel.example.test/private/"
