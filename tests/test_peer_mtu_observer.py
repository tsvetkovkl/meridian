"""Plan observation of peer MTU is read-only and requires positive ownership."""

from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import replace
from subprocess import CompletedProcess
from unittest.mock import MagicMock

from meridian.compiler.models import PeerMtuPayload, make_resource
from meridian.diagnostics.peer_route_review import review_peer_route
from meridian.diagnostics.peer_route_status import managed_route_owner
from meridian.reconciler.peer_mtu_observer import PeerMtuObserver
from meridian.reconciler.peer_route_journal import PeerRouteJournal
from meridian.reconciler.peer_route_worker_bundle import worker_bundle
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT
from meridian.reconciler.resources import ResourceAction, ResourceReconcileError, observation_converges, resource_idempotency_key

SOURCE = "198.51.100.10"
PEER = "198.51.100.20"
BOOT = "11111111-1111-1111-1111-111111111111"
OWNER = managed_route_owner("fleet-one", "srv-exit", "srv-control")
BUNDLE = hashlib.sha256(worker_bundle()).hexdigest()
UNIT = hashlib.sha256(RESTORE_UNIT.encode()).hexdigest()


def snapshot(**changes) -> str:
    data = {
        "lookup": [{"dst": PEER, "gateway": "198.51.100.1", "dev": "eth0", "prefsrc": SOURCE}],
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


REVIEW = review_peer_route(snapshot(), PEER, 1450)
ROUTE = {
    "dst": PEER, "gateway": REVIEW.gateway, "dev": REVIEW.device, "prefsrc": SOURCE,
    "protocol": "static", "metric": REVIEW.metric, "flags": [],
    "metrics": [{"mtu": 1450, "advmss": 1410}],
}
INSTALLED = PeerRouteJournal(OWNER, BOOT, "prepared", REVIEW, "1" * 32, 100).record_add_success(BOOT)
COMMITTED = INSTALLED.commit(json.dumps([ROUTE]), BOOT)


def action(mtu=1450, fingerprint=REVIEW.fingerprint) -> ResourceAction:
    resource = make_resource(
        "peer-mtu:example",
        PeerMtuPayload(
            server_ref="srv-exit", peer_server_ref="srv-control", source_address=SOURCE,
            peer_address=PEER, mtu=mtu, advmss=mtu - 40, review_fingerprint=fingerprint,
        ),
    )
    plan_hash = "a" * 64
    return ResourceAction(
        resource=resource, generation=1, plan_hash=plan_hash, expected_hash=resource.desired_hash,
        idempotency_key=resource_idempotency_key(plan_hash=plan_hash, generation=1, resource=resource),
    )


def properties(enabled: bool) -> str:
    return (
        "LoadState=loaded\nFragmentPath=/etc/systemd/system/netmtu-restore@.service\n"
        "DropInPaths=\nActiveState=inactive\nJob=0\nNeedDaemonReload=no\n"
        f"UnitFileState={'enabled' if enabled else 'disabled'}\n"
    )


def evidence(record=None, routes=None, **changes) -> str:
    result = {
        "boot": BOOT, "record": record.encode().decode() if record else None,
        "routes": routes or [], "bundle": BUNDLE, "unit": UNIT,
        "restore": properties(record is not None),
    }
    result.update(changes)
    return json.dumps(result)


def observe(output, resource=None, *, route_snapshot=None, code=0, snapshot_code=0):
    conn = MagicMock()
    replies = [CompletedProcess([], code, output, "")]
    if route_snapshot is not None:
        replies.append(CompletedProcess([], snapshot_code, route_snapshot, ""))
    conn.run.side_effect = replies
    connect = MagicMock(return_value=conn)
    reviewed = resource if resource is not None else action()
    result = PeerMtuObserver("fleet-one", connect).observe(reviewed, None)
    connect.assert_called_once_with("srv-exit")
    assert "--restore-unit" in conn.run.call_args_list[0].args[0]
    if route_snapshot is not None:
        assert conn.run.call_count == 2
        assert "route get" in conn.run.call_args_list[1].args[0]
    else:
        assert conn.run.call_count == 1
    return result


class TestPeerMtuObserver(unittest.TestCase):
    def test_matching_owned_committed_route_converges(self):
        assert observation_converges(action(), observe(evidence(COMMITTED, [ROUTE])))

    def test_committed_mtu_and_fingerprint_mismatch(self):
        for desired, detail in (
            (action(1400), "Observed MTU 1450"),
            (action(fingerprint="b" * 64), "fingerprint"),
        ):
            result = observe(evidence(COMMITTED, [ROUTE]), desired)
            assert not observation_converges(desired, result)
            assert detail in " ".join(result.mismatches)

    def test_unmanaged_fresh_review_is_pending_not_converged(self):
        result = observe(evidence(), route_snapshot=snapshot())
        assert not result.exists and not observation_converges(action(), result)
        assert "matches the requested fingerprint" in " ".join(result.mismatches)

    def test_unmanaged_without_worker(self):
        result = observe(evidence(bundle=None, unit=None, restore=None), route_snapshot=snapshot())
        assert not result.exists
        assert "Worker is not installed." in result.mismatches

    def test_stale_and_refused_review(self):
        for changed in (
            snapshot(matching=[{"dst": "default", "gateway": "198.51.100.1", "dev": "eth0", "metric": 200}]),
            snapshot(exact=[ROUTE]),
        ):
            result = observe(evidence(), route_snapshot=changed)
            assert not result.exists
            assert any("changed" in item or "refused" in item for item in result.mismatches)

    def test_conflict_is_not_adopted_or_re_reviewed(self):
        for data in (
            evidence(routes=[ROUTE]),
            evidence(replace(COMMITTED, owner_id="b" * 64), [ROUTE]),
            evidence(COMMITTED, [{**ROUTE, "metrics": [{"mtu": 1400, "advmss": 1360}]}]),
        ):
            result = observe(data)
            assert result.exists and not result.remote_id
            assert any("CONFLICT" in item for item in result.mismatches)

    def test_pending_drift_and_disabled_restore(self):
        for data in (
            evidence(INSTALLED, [ROUTE]),
            evidence(COMMITTED),
            evidence(COMMITTED, [ROUTE], restore=properties(False)),
            evidence(COMMITTED, [ROUTE], bundle="c" * 64),
            evidence(COMMITTED, boot="22222222-2222-2222-2222-222222222222"),
        ):
            assert not observation_converges(action(), observe(data))

    def test_missing_or_invalid_evidence_is_not_absence(self):
        for data in ("not json", evidence(restore=None), evidence(COMMITTED, [ROUTE], restore=None)):
            with self.assertRaises(ResourceReconcileError):
                observe(data)
        with self.assertRaises(ResourceReconcileError):
            observe("", code=255)
        with self.assertRaises(ResourceReconcileError):
            observe(evidence(), route_snapshot="bad snapshot")
        with self.assertRaises(ResourceReconcileError):
            observe(evidence(), route_snapshot="", snapshot_code=255)
