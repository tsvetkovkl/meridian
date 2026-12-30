"""Trial ordering, rollback ownership and failure behavior without live networking."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from meridian.diagnostics.peer_route_review import RouteReviewRefused
from meridian.reconciler import peer_route_trial as trial
from meridian.reconciler.peer_route_guard import guarded_peer_route

PEER = "198.51.100.20"


def snapshot(*, interface_mtu: int = 1500) -> str:
    rows = {
        "lookup": [{"dst": PEER, "gateway": "198.51.100.1", "dev": "eth0", "prefsrc": "198.51.100.10"}],
        "exact": [],
        "matching": [{"dst": "default", "gateway": "198.51.100.1", "dev": "eth0"}],
        "rules": [
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"},
            {"priority": 32767, "src": "all", "table": "default"},
        ],
        "links": [{"ifname": "eth0", "mtu": interface_mtu, "flags": ["UP"]}],
    }
    return "".join(f"@@ {key}\n{json.dumps(value)}\n" for key, value in rows.items()) + "@@ done\n"


def route(**changes) -> str:
    row = {
        "dst": PEER, "gateway": "198.51.100.1", "dev": "eth0",
        "prefsrc": "198.51.100.10", "protocol": "static", "metric": 42760,
        "metrics": [{"mtu": 1450, "advmss": 1410}], "flags": [],
    }
    row.update(changes)
    return json.dumps([row])


class TrialHost:
    def __init__(self, directory: Path, monkeypatch) -> None:
        self.directory = directory
        self.events: list[str] = []
        self.current = "[]"
        self.timer_live = True
        self.change_after_timer = False
        self.fail_add = False
        self.approval = guarded_peer_route(snapshot(), PEER, 1450).review.fingerprint
        monkeypatch.setattr(trial, "checked", self.checked)
        monkeypatch.setattr(trial, "snapshot", self.snapshot)
        monkeypatch.setattr(trial, "exact_routes", lambda _peer: self.current)

    def snapshot(self, _peer: str) -> str:
        self.events.append("observe")
        return snapshot(interface_mtu=1492 if self.change_after_timer and "timer" in self.events else 1500)

    def checked(self, argv) -> str:
        if argv[0] == "systemd-run":
            self.events.append("timer")
            assert "--on-active=180s" in argv
            assert argv[-2:] == ("rollback", str(self.directory))
            assert (self.directory / "review.json").exists()
            assert not (self.directory / "owner").exists()
        elif argv[0] == "systemctl":
            self.events.append("timer-verify")
            return "active" if self.timer_live else "inactive"
        elif argv[3] == "add":
            self.events.append("add")
            assert self.events[-3:] == ["timer-verify", "observe", "add"]
            assert not (self.directory / "owner").exists()
            if self.fail_add:
                raise RuntimeError("simulated add failure")
            self.current = route()
        elif argv[3] == "del":
            self.events.append("del")
            assert (self.directory / "owner").exists()
            self.current = "[]"
        else:
            pytest.fail(f"Unexpected command {argv!r}")
        return ""

    def apply(self) -> str:
        return trial.apply_trial(self.directory, PEER, 1450, self.approval, 180)


def test_timer_is_armed_verified_and_left_running(tmp_path, monkeypatch) -> None:
    host = TrialHost(tmp_path, monkeypatch)
    assert "Trial active" in host.apply()
    assert host.events == ["observe", "timer", "timer-verify", "observe", "add"]
    assert (tmp_path / "owner").read_text().strip() == host.approval
    assert "Rollback complete" in trial.rollback_trial(tmp_path)
    assert host.events[-1] == "del"
    assert not (tmp_path / "owner").exists()
    assert "Rollback complete" in trial.rollback_trial(tmp_path)
    assert host.events.count("del") == 1


def test_inactive_timer_prevents_mutation(tmp_path, monkeypatch) -> None:
    host = TrialHost(tmp_path, monkeypatch)
    host.timer_live = False
    with pytest.raises(RuntimeError, match="not active"):
        host.apply()
    assert "add" not in host.events and not (tmp_path / "owner").exists()


def test_stale_review_never_arms_timer(tmp_path, monkeypatch) -> None:
    host = TrialHost(tmp_path, monkeypatch)
    host.approval = "0" * 64
    with pytest.raises(RouteReviewRefused, match="Review changed"):
        host.apply()
    assert host.events == ["observe"]


def test_role_drift_after_timer_never_adds_route(tmp_path, monkeypatch) -> None:
    host = TrialHost(tmp_path, monkeypatch)
    host.change_after_timer = True
    with pytest.raises(RouteReviewRefused, match="review"):
        host.apply()
    assert "add" not in host.events
    assert "Rollback complete" in trial.rollback_trial(tmp_path)


def test_failed_add_does_not_claim_foreign_route(tmp_path, monkeypatch) -> None:
    host = TrialHost(tmp_path, monkeypatch)
    host.fail_add = True
    with pytest.raises(RuntimeError, match="simulated"):
        host.apply()
    assert not (tmp_path / "owner").exists()
    host.current = route()
    with pytest.raises(RouteReviewRefused, match="refusing deletion"):
        trial.rollback_trial(tmp_path)
    assert "del" not in host.events


def test_changed_route_refuses_rollback(tmp_path, monkeypatch) -> None:
    host = TrialHost(tmp_path, monkeypatch)
    host.apply()
    host.current = route(metric=55)
    with pytest.raises(RouteReviewRefused, match="refusing deletion"):
        trial.rollback_trial(tmp_path)
    assert "del" not in host.events


def test_failed_timer_schedule_never_adds_route(tmp_path, monkeypatch) -> None:
    host = TrialHost(tmp_path, monkeypatch)

    def failure(argv):
        assert argv[0] == "systemd-run"
        raise RuntimeError("timer failed")

    monkeypatch.setattr(trial, "checked", failure)
    with pytest.raises(RuntimeError, match="timer failed"):
        host.apply()
    assert "add" not in host.events and not (tmp_path / "owner").exists()

