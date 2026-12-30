"""Peer-route writes must be scoped, reviewed and ownership-checked."""

from __future__ import annotations

import json

import pytest

from meridian.diagnostics.peer_route_review import RouteReviewRefused
from meridian.reconciler.peer_route_guard import PeerRouteState, guarded_peer_route

PEER = "198.51.100.20"


def snapshot(**overrides) -> str:
    rows = {
        "lookup": [{"dst": PEER, "gateway": "198.51.100.1", "dev": "eth0", "prefsrc": "198.51.100.10"}],
        "exact": [],
        "matching": [{"dst": "default", "gateway": "198.51.100.1", "dev": "eth0"}],
        "rules": [
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"},
            {"priority": 32767, "src": "all", "table": "default"},
        ],
        "links": [{"ifname": "eth0", "mtu": 1500, "flags": ["UP"]}],
    }
    rows.update(overrides)
    return "".join(f"@@ {key}\n{json.dumps(value)}\n" for key, value in rows.items()) + "@@ done\n"


def route(**overrides):
    row = {
        "dst": PEER, "gateway": "198.51.100.1", "dev": "eth0",
        "prefsrc": "198.51.100.10", "protocol": "static", "metric": 42760,
        "metrics": [{"mtu": 1450, "advmss": 1410}], "flags": [],
    }
    row.update(overrides)
    return row


def test_add_and_rollback_are_scoped_to_the_same_reviewed_host_route() -> None:
    guard = guarded_peer_route(snapshot(), PEER, 1450)
    fingerprint = guard.review.fingerprint
    add = guard.add_argv(snapshot(), approved_fingerprint=fingerprint)
    assert add == (
        "ip", "-4", "route", "add", f"{PEER}/32", "table", "main",
        "via", "198.51.100.1", "dev", "eth0", "src", "198.51.100.10",
        "proto", "static", "metric", "42760", "mtu", "1450", "advmss", "1410",
    )
    evidence = json.dumps([route()])
    assert guard.state(evidence, owner_fingerprint=fingerprint) is PeerRouteState.OWNED
    assert guard.rollback_argv(evidence, owner_fingerprint=fingerprint) == (*add[:3], "del", *add[4:])
    assert guard.rollback_argv("[]", owner_fingerprint=fingerprint) is None
    assert guard.state(json.dumps([route(metrics={"mtu": 1450, "advmss": 1410})]),
                       owner_fingerprint=fingerprint) is PeerRouteState.OWNED


def test_adding_requires_fresh_evidence_and_approval() -> None:
    guard = guarded_peer_route(snapshot(), PEER, 1450)
    with pytest.raises(RouteReviewRefused, match="review"):
        guard.add_argv(snapshot(), approved_fingerprint="0" * 64)
    changed = snapshot(links=[{"ifname": "eth0", "mtu": 1492, "flags": ["UP"]}])
    with pytest.raises(RouteReviewRefused, match="review"):
        guard.add_argv(changed, approved_fingerprint=guard.review.fingerprint)
    with pytest.raises(RouteReviewRefused, match="exact peer route"):
        guard.add_argv(snapshot(exact=[route()]), approved_fingerprint=guard.review.fingerprint)


@pytest.mark.parametrize(
    "rows",
    [
        [route(metric=99)],
        [route(metrics={"mtu": 1400, "advmss": 1360})],
        [route(metrics={"mtu": 1450, "advmss": 1410, "rtt": 10})],
        [route(metrics=[{"mtu": 1450}, {"advmss": 1410}])],
        [route(metrics=[{"mtu": 1450, "advmss": 1410, "rtt": 10}])],
        [route(table=100)],
        [route(protocol="boot")],
        [route(prefsrc="198.51.100.11")],
        [route(dev="eth1")],
        [route(), route(table=100)],
        [route(nhid=10)],
    ],
)
def test_modified_or_ambiguous_route_is_never_deleted(rows) -> None:
    guard = guarded_peer_route(snapshot(), PEER, 1450)
    evidence = json.dumps(rows)
    assert guard.state(evidence, owner_fingerprint=guard.review.fingerprint) is PeerRouteState.CONFLICT
    with pytest.raises(RouteReviewRefused, match="refusing deletion"):
        guard.rollback_argv(evidence, owner_fingerprint=guard.review.fingerprint)


@pytest.mark.parametrize("owner", [None, "", "0" * 64])
def test_identical_route_without_ownership_is_foreign(owner) -> None:
    guard = guarded_peer_route(snapshot(), PEER, 1450)
    evidence = json.dumps([route()])
    assert guard.state(evidence, owner_fingerprint=owner) is PeerRouteState.CONFLICT
    with pytest.raises(RouteReviewRefused):
        guard.rollback_argv(evidence, owner_fingerprint=owner)


@pytest.mark.parametrize("evidence", ["", "null", "{}", "[null]", "truncated"])
def test_unavailable_evidence_is_not_absence(evidence) -> None:
    guard = guarded_peer_route(snapshot(), PEER, 1450)
    with pytest.raises(ValueError):
        guard.rollback_argv(evidence, owner_fingerprint=guard.review.fingerprint)

