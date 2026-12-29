"""Read-only per-peer MTU review against synthetic iproute2 evidence."""

from __future__ import annotations

import json
import subprocess

import pytest

from meridian.diagnostics.peer_route_review import (
    RouteReviewRefused,
    check_peer_route_review,
    parse_review_mtu,
    review_peer_route,
)

PEER = "198.51.100.20"


def snapshot(**changes) -> str:
    data = {
        "lookup": [{"dst": PEER, "gateway": "198.51.100.1", "dev": "eth0", "prefsrc": "198.51.100.10"}],
        "exact": [],
        "matching": [{"dst": "default", "gateway": "198.51.100.1", "dev": "eth0", "metric": 100}],
        "rules": [
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"},
            {"priority": 32767, "src": "all", "table": "default"},
        ],
        "links": [{"ifname": "eth0", "mtu": 1500, "flags": ["UP", "LOWER_UP"]}],
    }
    data.update(changes)
    return "".join(f"@@ {key}\n{json.dumps(value)}\n" for key, value in data.items()) + "@@ done\n"


def test_review_is_deterministic_and_peer_specific() -> None:
    review = review_peer_route(snapshot(), PEER, 1450)
    assert (review.peer, review.gateway, review.device) == (PEER, "198.51.100.1", "eth0")
    assert (review.mtu, review.advmss, review.metric) == (1450, 1410, 42760)
    assert review.fingerprint == review_peer_route(snapshot(), PEER, 1450).fingerprint
    assert review.fingerprint != review_peer_route(snapshot(), PEER, 1400).fingerprint


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"exact": [{"dst": PEER}]}, "exact peer route"),
        ({"rules": [{"priority": 100, "src": "all", "table": 100}]}, "policy routing"),
        ({"matching": [{"dst": "198.51.100.0/24", "dev": "eth0"}]}, "default route"),
        ({"links": [{"ifname": "eth0", "mtu": 1400, "flags": ["UP"]}]}, "exceeds"),
        ({"matching": [{"dst": "default", "gateway": "198.51.100.1", "dev": "eth0",
                        "metrics": {"mtu": 1400}}]}, "explicit transport"),
        ({"lookup": [{"dst": PEER, "dev": "eth0", "gateway": "198.51.100.1",
                      "prefsrc": "198.51.100.10", "mtu": 1400}]}, "reported route MTU"),
        ({"lookup": [{"dst": PEER, "dev": "eth0", "nhid": 42}]}, "next-hop"),
        ({"lookup": [{"dst": PEER, "dev": "eth0", "gateway": "203.0.113.1",
                      "prefsrc": "198.51.100.10"}]}, "default gateway"),
    ],
)
def test_unsafe_or_ambiguous_routes_are_refused(changes, message) -> None:
    with pytest.raises(RouteReviewRefused, match=message):
        review_peer_route(snapshot(**changes), PEER, 1450)


@pytest.mark.parametrize("value", ["0", "1279", "1501", "1450;true", "-1", "1450.0"])
def test_invalid_mtu_is_refused(value) -> None:
    with pytest.raises(ValueError):
        parse_review_mtu(value)


def test_missing_or_malformed_snapshot_is_not_a_success() -> None:
    with pytest.raises(ValueError):
        review_peer_route(snapshot().removesuffix("@@ done\n"), PEER, 1450)
    with pytest.raises(ValueError):
        review_peer_route(snapshot().replace("@@ exact\n[]", "@@ exact\nnull"), PEER, 1450)


@pytest.mark.parametrize(
    ("output", "returncode", "status"),
    [
        (snapshot(), 0, "passed"),
        (snapshot(exact=[{"dst": PEER}]), 0, "warning"),
        ("", 255, "skipped"),
        ("@@ done\n", 0, "skipped"),
    ],
)
def test_preview_uses_read_only_ssh_and_verification_contract(output, returncode, status) -> None:
    class Connection:
        def run(self, command, timeout=30, *, sudo=None):
            assert timeout == 20 and sudo is False
            assert 'route get' in command and 'rule show' in command
            for mutation in ("route add", "route replace", "route del", "sysctl", "systemctl"):
                assert mutation not in command
            return subprocess.CompletedProcess(command, returncode, stdout=output, stderr="")

    result = check_peer_route_review(Connection(), PEER, 1450)
    assert result.status == status
    if status == "passed":
        assert "No settings changed" in result.findings[0].message
        assert "advmss 1410" in result.findings[0].message
