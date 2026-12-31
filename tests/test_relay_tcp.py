"""Check the binding between local listeners and the saved gateway."""

from dataclasses import replace
from unittest.mock import Mock, patch

import pytest

from meridian.reconciler import relay_tcp

from meridian.reconciler.relay_tcp import parse_hop
from meridian.reconciler.resources import ResourceReconcileError

CONFIG = (
    "[network]\nno_tcp = false\nuse_udp = false\n\n[[endpoints]]\n"
    'listen = "0.0.0.0:443"\nremote = "192.0.2.7:21443"\n'
)


def test_tcp_uses_distinct_listen_and_gateway_ports() -> None:
    assert parse_hop(CONFIG, "192.0.2.7", 443) == ("127.0.0.1:443", "192.0.2.7:21443", 21443)


def test_tcp_ipv6() -> None:
    config = CONFIG.replace("0.0.0.0", "[::]").replace("192.0.2.7", "[2001:db8::7]")
    assert parse_hop(config, "2001:db8::7", 443) == ("[::1]:443", "[2001:db8::7]:21443", 21443)


@pytest.mark.parametrize("config", [
    CONFIG.replace("192.0.2.7", "192.0.2.8"),
    CONFIG.replace("192.0.2.7", "example.test"),
    CONFIG.replace("21443", "65536"),
    CONFIG.replace("21443", "0"),
    CONFIG.replace(":443", ":444"),
    CONFIG.replace("no_tcp = false", "no_tcp = true"),
    CONFIG + CONFIG,
])
def test_unreviewed_endpoints_are_rejected(config: str) -> None:
    with pytest.raises(ResourceReconcileError):
        parse_hop(config, "192.0.2.7", 443)

REVIEW = relay_tcp.Review("relay", "monitor", 34, "realm.service", "gateway", 443, 21443,
                          "0.2.22", "digest", "private endpoints")


def test_review_change_stops_before_writes() -> None:
    conn = Mock()
    with patch.object(relay_tcp, "preview", return_value=replace(REVIEW, revision=35)):
        with pytest.raises(ResourceReconcileError, match="Review changed"):
            relay_tcp.enable(Mock(), Mock(), conn, Mock(), REVIEW)
    assert not conn.mock_calls


@pytest.mark.parametrize("code", [1, 255])
def test_restore_only_after_confirmed_restart_failure(code: int) -> None:
    conn = Mock()
    conn.put_text.return_value.returncode = 0
    conn.run.side_effect = [Mock(returncode=c) for c in (0, 0, code, 0, 0)]
    with (
        patch.object(relay_tcp, "preview", return_value=REVIEW),
        patch.object(relay_tcp, "_require_digest"),
        patch.object(relay_tcp, "_unit_unchanged"),
        patch.object(relay_tcp.admission, "_root_file"),
        patch.object(relay_tcp.admission, "_read", return_value=relay_tcp.DROP),
        patch.object(relay_tcp.admission, "_status"),
        patch.object(relay_tcp.admission, "reviewed_relay_topology",
                     return_value=("monitor", 34, ("realm.service",))),
    ):
        error = relay_tcp.UnknownResourceOutcome if code == 255 else ResourceReconcileError
        with pytest.raises(error, match="outcome unknown" if code == 255 else "Original unit restarted"):
            relay_tcp.enable(Mock(), Mock(), conn, Mock(), REVIEW)
    commands = [call.args[0] for call in conn.run.call_args_list]
    assert commands.count("systemctl restart netmon.service") == (1 if code == 255 else 2)
    assert any(cmd.startswith("rm -- ") for cmd in commands) == (code == 1)
    assert "private endpoints" not in repr(REVIEW)
