"""DEV controller with fake SSH: no server or route is mutated by these tests."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from subprocess import CompletedProcess, TimeoutExpired

from meridian.diagnostics.peer_route_review import PeerRouteReview
from meridian.diagnostics.peer_route_status import managed_route_owner
from meridian.reconciler.peer_route_control import PeerRouteControl
from meridian.reconciler.peer_route_journal import PeerRouteJournal


PEER = "198.51.100.20"
SOURCE = "198.51.100.10"
BOOT = "11111111-1111-1111-1111-111111111111"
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


class FakeRemote:
    def __init__(self):
        self.record = None
        self.routes = []
        self.enabled = False
        self.timer = True
        self.bad_artifact = False
        self.dropin = ""
        self.fail_probe = 0
        self.probes = 0
        self.fail_action = ""
        self.actions = []
        self.control = PeerRouteControl(self.run, SOURCE, PEER, OWNER)

    def run(self, argv, timeout):
        result = ""
        code = 0
        if argv[0] == "/usr/bin/python3":
            result = json.dumps({
                "boot": BOOT, "record": self.record.encode().decode() if self.record else None,
                "routes": self.routes, "bundle": "a" * 64 if self.bad_artifact else self.control.bundle_hash,
                "unit": self.control.unit_hash,
            })
        elif argv[:2] == ("systemctl", "show"):
            result = (
                "LoadState=loaded\nFragmentPath=/etc/systemd/system/netmtu-restore@.service\n"
                f"DropInPaths={self.dropin}\nActiveState=inactive\nJob=0\nNeedDaemonReload=no\n"
                f"UnitFileState={'enabled' if self.enabled else 'disabled'}\n"
            )
        elif argv[:2] == ("systemctl", "is-active"):
            result = "active" if self.timer else "inactive"
        elif argv[0] == "ping":
            self.probes += 1
            code = int(self.probes == self.fail_probe)
        elif argv[0] == "systemd-run":
            action = argv[argv.index("/usr/lib/netmtu/worker.zip") + 1]
            self.actions.append(action)
            if action == "stage":
                self.record, self.routes = INSTALLED, [ROUTE]
            elif action == "commit":
                self.record = COMMITTED
            elif action == "retire":
                assert not self.enabled
                self.record, self.routes = None, []
            if action == self.fail_action:
                raise TimeoutExpired(argv, timeout)
        elif argv[:2] == ("systemctl", "enable"):
            self.actions.append("enable")
            assert self.record == COMMITTED
            code = int(self.fail_action == "enable")
            self.enabled = not code
        elif argv[:2] == ("systemctl", "disable"):
            self.actions.append("disable")
            code = int(self.fail_action == "disable")
            if not code:
                self.enabled = False
        else:
            raise AssertionError(argv)
        return CompletedProcess(argv, code, result, "")

    def apply(self, confirm=lambda word, remaining: word == "COMMIT"):
        return self.control.apply(1450, REVIEW.fingerprint, confirm)


class TestControl(unittest.TestCase):
    def test_commit_then_enable_and_retire(self):
        remote = FakeRemote()
        assert remote.apply()
        assert remote.actions == ["stage", "commit", "enable"]
        assert remote.control.retire(lambda word, _: word == "RETIRE")
        assert remote.actions == ["stage", "commit", "enable", "disable", "retire"]
        assert remote.record is None and not remote.enabled

    def test_decline_leaves_timer(self):
        remote = FakeRemote()
        assert not remote.apply(lambda *_: False)
        assert remote.actions == ["stage"] and remote.timer and not remote.enabled

    def test_probe_failures_do_not_commit(self):
        for probe in (1, 2):
            remote = FakeRemote()
            remote.fail_probe = probe
            with self.assertRaises(RuntimeError):
                remote.apply()
            assert remote.actions == ([] if probe == 1 else ["stage"])

    def test_timer_missing(self):
        remote = FakeRemote()
        remote.timer = False
        with self.assertRaises(ValueError):
            remote.apply()
        assert remote.actions == ["stage"]

    def test_artifacts_foreign_route_and_unit_override(self):
        for field, value in (("bad_artifact", True), ("routes", [ROUTE]), ("dropin", "/tmp/custom.conf")):
            remote = FakeRemote()
            setattr(remote, field, value)
            with self.assertRaises(ValueError):
                remote.apply()
            assert not remote.actions

    def test_wrong_stage_review(self):
        remote = FakeRemote()
        with self.assertRaises(ValueError):
            remote.control.apply(1450, "a" * 64, lambda *_: True)
        assert remote.actions == ["stage"]

    def test_lost_commit_response_does_not_enable(self):
        remote = FakeRemote()
        remote.fail_action = "commit"
        with self.assertRaises(TimeoutExpired):
            remote.apply()
        assert remote.actions == ["stage", "commit"] and not remote.enabled

    def test_enable_failure_is_resumable(self):
        remote = FakeRemote()
        remote.fail_action = "enable"
        with self.assertRaises(RuntimeError):
            remote.apply()
        assert remote.record == COMMITTED and not remote.enabled
        remote.fail_action = ""
        remote.control.resume_activation(REVIEW.fingerprint)
        assert remote.enabled

    def test_disable_failure_does_not_retire(self):
        remote = FakeRemote()
        remote.apply()
        remote.fail_action = "disable"
        with self.assertRaises(RuntimeError):
            remote.control.retire(lambda *_: True)
        assert remote.actions[-1] == "disable" and remote.record == COMMITTED

    def test_foreign_owner_and_pending_cannot_retire(self):
        for record in (replace(COMMITTED, owner_id="b" * 64), INSTALLED):
            remote = FakeRemote()
            remote.record, remote.routes = record, [ROUTE]
            with self.assertRaises(ValueError):
                remote.control.retire(lambda *_: True)
            assert not remote.actions

    def test_stage_changed_during_prompt(self):
        remote = FakeRemote()
        def confirm(*_):
            remote.record, remote.routes = None, []
            return True
        with self.assertRaises(ValueError):
            remote.apply(confirm)
        assert remote.actions == ["stage"]

    def test_already_absent_retire(self):
        remote = FakeRemote()
        assert remote.control.retire(lambda *_: False)
        assert not remote.actions
