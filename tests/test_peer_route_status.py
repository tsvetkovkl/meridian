"""The CLI observation must never confuse a matching route with ownership."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace

from meridian.diagnostics.peer_route_review import PeerRouteReview
from meridian.diagnostics.peer_route_status import REMOTE_STATUS, classify_status, managed_route_owner
from meridian.reconciler.peer_route_journal import PeerRouteJournal

PEER = "198.51.100.20"
SOURCE = "198.51.100.10"
BOOT = "11111111-1111-1111-1111-111111111111"
NEXT_BOOT = "22222222-2222-2222-2222-222222222222"
OWNER = managed_route_owner("fleet-one", "server-a", "server-b")
REVIEW = PeerRouteReview(PEER, SOURCE, "198.51.100.1", "eth0", 1500, 0, 1450, 1410)
ROUTE = {
    "dst": PEER, "gateway": REVIEW.gateway, "dev": REVIEW.device, "prefsrc": SOURCE,
    "protocol": "static", "metric": REVIEW.metric, "flags": [],
    "metrics": [{"mtu": 1450, "advmss": 1410}],
}
PREPARED = PeerRouteJournal(OWNER, BOOT, "prepared", REVIEW, "1" * 32, 100)
INSTALLED = PREPARED.record_add_success(BOOT)
COMMITTED = INSTALLED.commit(json.dumps([ROUTE]), BOOT)
BUNDLE = "a" * 64
UNIT = "b" * 64


def status(record: PeerRouteJournal | None = None, routes: list | None = None, **changes):
    evidence = {
        "boot": BOOT, "record": record.encode().decode() if record else None,
        "routes": routes if routes is not None else [], "bundle": None, "unit": None, **changes,
    }
    return classify_status(
        json.dumps(evidence), source=SOURCE, peer=PEER, owner=OWNER, bundle_hash=BUNDLE, unit_hash=UNIT
    )


class TestStatus(unittest.TestCase):
    def test_owner_is_directional_and_fleet_scoped(self):
        assert OWNER == managed_route_owner("fleet-one", "server-a", "server-b")
        assert OWNER != managed_route_owner("fleet-two", "server-a", "server-b")
        assert OWNER != managed_route_owner("fleet-one", "server-b", "server-a")

    def test_unmanaged_no_artifacts(self):
        result = status()
        assert result.state == "unmanaged" and result.worker == "not installed"

    def test_unowned_route_never_adopted(self):
        assert status(routes=[ROUTE]).state == "conflict"
        assert status(PREPARED, [ROUTE]).state == "conflict"
        assert status(replace(COMMITTED, owner_id="c" * 64), [ROUTE]).state == "conflict"

    def test_committed_current_boot_and_drift(self):
        assert status(COMMITTED, [ROUTE]).state == "committed"
        assert status(COMMITTED).state == "drift"
        assert status(COMMITTED, [{**ROUTE, "metric": 1}]).state == "conflict"

    def test_old_boot_requires_absence_before_restore(self):
        assert status(COMMITTED, boot=NEXT_BOOT).state == "restore-pending"
        assert status(COMMITTED, [ROUTE], boot=NEXT_BOOT).state == "conflict"

    def test_pending_and_retiring_are_not_committed(self):
        assert status(PREPARED).state == "pending"
        assert status(INSTALLED, [ROUTE]).state == "pending"
        assert status(COMMITTED.begin_retirement(), [ROUTE]).state == "retiring"

    def test_failure_has_distinct_state(self):
        record = replace(PREPARED, phase="failed", restoring=True)
        assert status(record).state == "failed"
        assert status(record, [ROUTE]).state == "conflict"

    def test_artifact_integrity_is_not_service_enablement(self):
        result = status(bundle=BUNDLE, unit=UNIT)
        assert result.worker == "artifact contents match (service enablement not checked)"
        assert status(bundle=BUNDLE).worker == "incomplete or different artifacts"
        assert status(bundle="c" * 64, unit=UNIT).worker == "incomplete or different artifacts"

    def test_malformed_evidence_never_means_absence(self):
        for invalid in ({"boot": "not a boot"}, {"record": "bad"}, {"routes": {}}, {"bundle": "bad"}):
            with self.assertRaises(ValueError):
                status(**invalid)

    def test_read_only_remote_program_compiles(self):
        compile(REMOTE_STATUS, "<remote-status>", "exec")
        assert "os.O_CREAT" not in REMOTE_STATUS
        assert '"route", "show"' in REMOTE_STATUS
