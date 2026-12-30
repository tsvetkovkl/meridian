"""Persistent peer-route ownership must be conservative across crashes and boots."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from meridian.diagnostics.peer_route_review import PeerRouteReview, RouteReviewRefused
from meridian.reconciler.peer_route_guard import PeerRouteState
from meridian.reconciler.peer_route_journal import PeerRouteJournal, locked_peer_journal

PEER = "198.51.100.20"
BOOT = "11111111-1111-1111-1111-111111111111"
NEXT_BOOT = "22222222-2222-2222-2222-222222222222"
OWNER = "a" * 64
ATTEMPT = "1" * 32
NEXT_ATTEMPT = "2" * 32
REVIEW = PeerRouteReview(PEER, "198.51.100.10", "198.51.100.1", "eth0", 1500, 0, 1450, 1410)


def route(**changes: object) -> str:
    row = {
        "dst": PEER,
        "gateway": REVIEW.gateway,
        "dev": REVIEW.device,
        "prefsrc": REVIEW.source,
        "protocol": "static",
        "metric": REVIEW.metric,
        "metrics": [{"mtu": REVIEW.mtu, "advmss": REVIEW.advmss}],
        "flags": [],
    }
    return json.dumps([{**row, **changes}])


def snapshot(*, interface_mtu: int = 1500, exact: str = "[]") -> str:
    rows = {
        "lookup": [{"dst": PEER, "gateway": REVIEW.gateway, "dev": REVIEW.device, "prefsrc": REVIEW.source}],
        "exact": json.loads(exact),
        "matching": [{"dst": "default", "gateway": REVIEW.gateway, "dev": REVIEW.device}],
        "rules": [
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"},
            {"priority": 32767, "src": "all", "table": "default"},
        ],
        "links": [{"ifname": REVIEW.device, "mtu": interface_mtu, "flags": ["UP"]}],
    }
    return "".join(f"@@ {key}\n{json.dumps(value)}\n" for key, value in rows.items()) + "@@ done\n"


class TestPeerRouteJournal(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "state"
        self.locks = Path(self.temp.name) / "locks"
        self.state.mkdir(mode=0o700)
        self.locks.mkdir(mode=0o700)
        self.prepared = PeerRouteJournal(OWNER, BOOT, "prepared", REVIEW, ATTEMPT, 100)
        self.installed = self.prepared.record_add_success(BOOT)
        self.committed = self.installed.commit(route(), BOOT)

    def lock(self):
        return locked_peer_journal(self.state, self.locks, PEER, uid=os.geteuid())

    def test_prepared_record_never_confers_ownership(self) -> None:
        assert self.prepared.state(route(), BOOT) is PeerRouteState.CONFLICT
        with self.assertRaises(RouteReviewRefused):
            self.prepared.removal_argv(route(), BOOT)
        assert self.prepared.removal_argv("[]", BOOT) is None
        with self.assertRaises(RouteReviewRefused):
            self.prepared.commit(route(), BOOT)

    def test_installed_current_boot_can_roll_back(self) -> None:
        assert self.installed.state(route(), BOOT) is PeerRouteState.OWNED
        command = self.installed.removal_argv(route(), BOOT)
        assert command is not None
        assert command[3:5] == ("del", PEER + "/32")
        for evidence in (route(metric=123), route(dev="eth9")):
            with self.assertRaises(RouteReviewRefused):
                self.installed.removal_argv(evidence, BOOT)

    def test_commit_requires_verified_route(self) -> None:
        for evidence, boot in (("[]", BOOT), (route(metric=9), BOOT), (route(), NEXT_BOOT)):
            with self.assertRaises(RouteReviewRefused):
                self.installed.commit(evidence, boot)

    def test_owner_identity_is_checked_separately(self) -> None:
        self.committed.require_owner(OWNER)
        with self.assertRaises(RouteReviewRefused):
            self.committed.require_owner("b" * 64)

    def test_previous_boot_is_not_ownership(self) -> None:
        assert self.committed.state(route(), NEXT_BOOT) is PeerRouteState.CONFLICT
        with self.assertRaises(RouteReviewRefused):
            self.committed.begin_retirement().removal_argv(route(), NEXT_BOOT)

    def test_restore_requires_committed_intent_and_fresh_review(self) -> None:
        restored = self.committed.prepare_restore(snapshot(), NEXT_BOOT, NEXT_ATTEMPT, 200)
        assert restored.phase == "prepared"
        assert restored.boot_id == NEXT_BOOT
        assert restored.state(route(), NEXT_BOOT) is PeerRouteState.CONFLICT
        for evidence in (snapshot(interface_mtu=1492), snapshot(exact=route())):
            with self.assertRaises(RouteReviewRefused):
                self.committed.prepare_restore(evidence, NEXT_BOOT, NEXT_ATTEMPT, 200)
        with self.assertRaises(RouteReviewRefused):
            self.installed.prepare_restore(snapshot(), NEXT_BOOT, NEXT_ATTEMPT, 200)
        with self.assertRaises(RouteReviewRefused):
            self.committed.begin_retirement().prepare_restore(snapshot(), NEXT_BOOT, NEXT_ATTEMPT, 200)

    def test_retirement_must_precede_removal(self) -> None:
        with self.assertRaises(RouteReviewRefused):
            self.committed.removal_argv(route(), BOOT)
        assert self.committed.begin_retirement().removal_argv(route(), BOOT) is not None

    def test_roundtrip_and_tamper_detection(self) -> None:
        assert PeerRouteJournal.decode(self.committed.encode()) == self.committed
        raw = json.loads(self.committed.encode())
        raw["review"]["mtu"] = 1440
        with self.assertRaises(ValueError):
            PeerRouteJournal.decode(json.dumps(raw).encode())
        raw = json.loads(self.committed.encode())
        raw["fingerprint"] = "0" * 64
        with self.assertRaises(ValueError):
            PeerRouteJournal.decode(json.dumps(raw).encode())

    def test_durable_transition_and_removal(self) -> None:
        with self.lock() as journal:
            assert journal.load() is None
            journal.save(self.prepared, expected=None)
            journal.save(self.installed, expected=self.prepared)
        with self.lock() as journal:
            assert journal.load() == self.installed
            assert journal.path.stat().st_mode & 0o777 == 0o600
            journal.save(self.committed, expected=self.installed)
            retiring = self.committed.begin_retirement()
            journal.save(retiring, expected=self.committed)
            with self.assertRaises(RouteReviewRefused):
                journal.clear(expected=retiring, exact_json=route(), boot_id=BOOT)
            journal.clear(expected=retiring, exact_json="[]", boot_id=BOOT)
            assert journal.load() is None

    def test_store_rejects_skipped_phase_stale_record_and_different_owner(self) -> None:
        with self.lock() as journal:
            with self.assertRaises(RouteReviewRefused):
                journal.save(self.committed, expected=None)
            journal.save(self.prepared, expected=None)
            for updated, expected in (
                (self.installed, None),
                (self.committed, self.prepared),
                (replace(self.installed, owner_id="b" * 64), self.prepared),
            ):
                with self.assertRaises(RouteReviewRefused):
                    journal.save(updated, expected=expected)
            assert journal.load() == self.prepared

    def test_malformed_record_is_not_absence(self) -> None:
        with self.lock() as journal:
            journal.save(self.prepared, expected=None)
            journal.path.write_bytes(b"not json")
            with self.assertRaises(ValueError):
                journal.load()
            with self.assertRaises(ValueError):
                journal.save(self.prepared, expected=None)

    def test_symlink_and_insecure_mode_refuse(self) -> None:
        with self.lock() as journal:
            target = self.state / "unrelated"
            target.write_text("untouched")
            journal.path.symlink_to(target)
            with self.assertRaises(OSError):
                journal.load()
            assert target.read_text() == "untouched"
            journal.path.unlink()
            journal.save(self.prepared, expected=None)
            journal.path.chmod(0o644)
            with self.assertRaises(ValueError):
                journal.load()

    def test_no_access_after_lock_release(self) -> None:
        with self.lock() as journal:
            journal.save(self.prepared, expected=None)
        with self.assertRaises(RuntimeError):
            journal.load()
