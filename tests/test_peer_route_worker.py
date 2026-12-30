"""Exercise detached peer route lifecycle with a fake kernel and systemd."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from meridian.diagnostics.peer_route_review import PeerRouteReview, RouteReviewRefused
from meridian.reconciler import peer_route_worker as worker
from meridian.reconciler.peer_route_journal import locked_peer_journal
from meridian.reconciler.peer_route_worker_bundle import worker_bundle

PEER = "198.51.100.20"
SOURCE = "198.51.100.10"
BOOT = "11111111-1111-1111-1111-111111111111"
NEXT_BOOT = "22222222-2222-2222-2222-222222222222"
OWNER = "a" * 64
ATTEMPT = "1" * 32
NEXT_ATTEMPT = "2" * 32
REVIEW = PeerRouteReview(PEER, SOURCE, "198.51.100.1", "eth0", 1500, 0, 1450, 1410)
EXACT = json.dumps([{
    "dst": PEER, "gateway": REVIEW.gateway, "dev": REVIEW.device, "prefsrc": SOURCE,
    "protocol": "static", "metric": REVIEW.metric, "flags": [],
    "metrics": [{"mtu": REVIEW.mtu, "advmss": REVIEW.advmss}],
}])


class TestWorker(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        state = Path(temp.name) / "state"
        locks = Path(temp.name) / "locks"
        state.mkdir(mode=0o700)
        locks.mkdir(mode=0o700)
        lock = locked_peer_journal(state, locks, PEER, uid=os.geteuid())
        self.journal = lock.__enter__()
        self.addCleanup(lock.__exit__, None, None, None)
        self.exact = "[]"
        self.boot = BOOT
        self.now = 1
        self.attempt = ATTEMPT
        self.timer = False
        self.fail_timer = False
        self.fail_add = False
        self.drift = False
        self.fail_probe_after_add = False
        self.events: list[str] = []
        for name, replacement in (
            ("checked", self.checked),
            ("snapshot", self.snapshot),
            ("exact_routes", lambda peer: self.exact),
            ("boot_id", lambda: self.boot),
            ("monotonic_ns", lambda: self.now),
            ("new_attempt", lambda: self.attempt),
        ):
            patcher = patch.object(worker, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def snapshot(self, peer: str) -> str:
        rows = {
            "lookup": [{"dst": peer, "gateway": REVIEW.gateway, "dev": "eth0", "prefsrc": SOURCE}],
            "exact": json.loads(self.exact),
            "matching": [{"dst": "default", "gateway": REVIEW.gateway, "dev": "eth0"}],
            "rules": [
                {"priority": 0, "src": "all", "table": "local"},
                {"priority": 32766, "src": "all", "table": "main"},
                {"priority": 32767, "src": "all", "table": "default"},
            ],
            "links": [{"ifname": "eth0", "mtu": 1492 if self.drift and self.timer else 1500, "flags": ["UP"]}],
        }
        return "".join(f"@@ {key}\n{json.dumps(value)}\n" for key, value in rows.items()) + "@@ done\n"

    def checked(self, argv: tuple[str, ...]) -> str:
        if argv[0] == "systemd-run":
            record = self.journal.load()
            assert record is not None and record.phase == "prepared"
            assert argv[-4:] == ("rollback", PEER, OWNER, record.attempt_id)
            self.events.append("arm")
            self.timer = not self.fail_timer
        elif argv[0] == "systemctl":
            return "active\n" if self.timer else "inactive\n"
        elif argv[:4] == ("ip", "-4", "route", "add"):
            assert self.timer and self.journal.load().phase == "prepared"
            self.events.append("add")
            self.exact = EXACT
            if self.fail_add:
                raise RuntimeError("add failed")
        elif argv[:4] == ("ip", "-4", "route", "del"):
            assert self.journal.load().phase in ("installed", "retiring")
            self.events.append("delete")
            self.exact = "[]"
        elif argv[0] == "ping":
            self.events.append("probe")
            if self.fail_probe_after_add and self.exact != "[]":
                raise RuntimeError("probe failed")
        else:
            raise AssertionError(argv)
        return ""

    def stage(self):
        return worker.stage(self.journal, SOURCE, 1450, REVIEW.fingerprint, OWNER)

    def committed(self):
        self.stage()
        return worker.commit(self.journal, OWNER, ATTEMPT)

    def reboot(self):
        self.boot = NEXT_BOOT
        self.attempt = NEXT_ATTEMPT
        self.timer = False
        self.exact = "[]"
        self.events.clear()

    def test_stage_commit_and_stale_timer(self):
        installed = self.stage()
        assert installed.phase == "installed"
        assert self.events == ["arm", "add"]
        assert worker.commit(self.journal, OWNER, ATTEMPT).phase == "committed"
        worker.rollback(self.journal, OWNER, ATTEMPT)
        assert self.exact == EXACT
        assert self.events == ["arm", "add"]

    def test_expiry_removes_only_pending_owned_route(self):
        self.stage()
        worker.rollback(self.journal, "b" * 64, ATTEMPT)
        worker.rollback(self.journal, OWNER, NEXT_ATTEMPT)
        assert self.exact == EXACT
        worker.rollback(self.journal, OWNER, ATTEMPT)
        assert self.exact == "[]" and self.journal.load() is None

    def test_stale_review_after_arming_refuses_add(self):
        self.drift = True
        with self.assertRaises(RouteReviewRefused):
            self.stage()
        assert self.events == ["arm"]
        worker.rollback(self.journal, OWNER, ATTEMPT)
        assert self.journal.load() is None

    def test_inactive_timer_refuses_add(self):
        self.fail_timer = True
        with self.assertRaises(RuntimeError):
            self.stage()
        assert self.exact == "[]"

    def test_failed_add_does_not_adopt_matching_route(self):
        self.fail_add = True
        with self.assertRaises(RuntimeError):
            self.stage()
        with self.assertRaises(RouteReviewRefused):
            worker.rollback(self.journal, OWNER, ATTEMPT)
        assert self.exact == EXACT
        assert self.journal.load().phase == "prepared"

    def test_expired_stage_refuses_commit(self):
        record = self.stage()
        self.now = record.deadline_ns
        with self.assertRaises(RouteReviewRefused):
            worker.commit(self.journal, OWNER, ATTEMPT)
        worker.rollback(self.journal, OWNER, ATTEMPT)
        assert self.exact == "[]"

    def test_retire_records_intent_before_delete(self):
        self.committed()
        worker.retire(self.journal, OWNER)
        assert self.exact == "[]" and self.journal.load() is None

    def test_restore_new_boot_with_fresh_attempt(self):
        self.committed()
        self.reboot()
        restored = worker.restore(self.journal)
        assert restored.phase == "committed" and restored.attempt_id == NEXT_ATTEMPT
        assert self.events == ["probe", "arm", "add", "probe"]
        worker.rollback(self.journal, OWNER, ATTEMPT)
        assert self.exact == EXACT

    def test_restore_failed_probe_preserves_failure_after_rollback(self):
        self.committed()
        self.reboot()
        self.fail_probe_after_add = True
        with self.assertRaises(RuntimeError):
            worker.restore(self.journal)
        worker.rollback(self.journal, OWNER, NEXT_ATTEMPT)
        assert self.exact == "[]" and self.journal.load().phase == "failed"
        with self.assertRaises(RouteReviewRefused):
            worker.restore(self.journal)
        worker.retire(self.journal, OWNER)
        assert self.journal.load() is None

    def test_no_adoption_on_new_boot(self):
        self.committed()
        self.reboot()
        self.exact = EXACT
        with self.assertRaises(RouteReviewRefused):
            worker.restore(self.journal)
        assert self.events == []

    def test_same_boot_drift_refuses_repair(self):
        self.committed()
        self.exact = "[]"
        with self.assertRaises(RouteReviewRefused):
            worker.restore(self.journal)

    def test_old_boot_timer_cannot_delete_even_matching_route(self):
        self.stage()
        self.boot = NEXT_BOOT
        worker.rollback(self.journal, OWNER, ATTEMPT)
        assert self.exact == EXACT

    def test_bundle_is_deterministic_and_runs_standalone_help(self):
        bundle = worker_bundle()
        assert worker_bundle() == bundle
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "worker.zip"
            path.write_bytes(bundle)
            result = subprocess.run(
                [sys.executable, "-I", str(path), "--help"], capture_output=True, text=True, timeout=10,
            )
        assert result.returncode == 0, result.stderr
        assert "restore" in result.stdout
