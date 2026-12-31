"""Upgrade admission is read-only and refuses uncertain or foreign monitor state."""

import hashlib
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from meridian.control.host_monitors import monitor_node_id
from meridian.control_artifacts import AgentBinary
from meridian.reconciler import relay_monitor_upgrade as upgrade
from meridian.reconciler.relay_monitor_install import render_monitor_unit
from meridian.reconciler.resources import ResourceReconcileError
from meridian.ssh import CommandResult

NODE = monitor_node_id("relay")
UNIT = "netfwd-0123456789abcdef.service"
OLD = "0.2.20+old"
NEW = "0.2.21+new"
OLD_SHA = "a" * 64
NEW_SHA = "b" * 64


def _fixture(monkeypatch: pytest.MonkeyPatch) -> tuple[Mock, Mock, Mock]:
    cluster = Mock()
    client = Mock()
    status = Mock(
        node_id=NODE, revision=None, spec_sha256=None, applied=None, reported=None,
        failed=[], capacity=SimpleNamespace(status="current"), agent_version=OLD,
        runtime=SimpleNamespace(versions=SimpleNamespace(xray=None, agent=OLD)),
    )
    status.runtime_available.return_value = True
    client.node.return_value = status
    conn = Mock()
    monkeypatch.setattr(upgrade, "reviewed_relay_topology", lambda *_args: (NODE, 3, (UNIT,)))
    monkeypatch.setattr(upgrade, "agent_binary", lambda _arch: AgentBinary(b"binary", NEW_SHA, NEW))

    def run(command: str, **_kwargs: Any) -> CommandResult:
        if command == "id -u":
            stdout = "0"
        elif command.startswith("for path"):
            stdout = ""
        elif command.startswith("test -f "):
            stdout = "0:0:644" if upgrade.MONITOR_UNIT_PATH in command else "0:0:755"
        elif command.startswith("sha256sum "):
            digest = (
                hashlib.sha256(render_monitor_unit().encode()).hexdigest()
                if upgrade.MONITOR_UNIT_PATH in command else OLD_SHA
            )
            stdout = digest + "  file"
        elif command.startswith("systemctl show --all"):
            stdout = "\n".join((
                "MainPID=456", "LoadState=loaded", "ActiveState=active", "SubState=running",
                "UnitFileState=enabled", f"FragmentPath={upgrade.MONITOR_UNIT_PATH}",
                "DropInPaths=", "NeedDaemonReload=no",
            ))
        elif command.startswith(upgrade.MONITOR_BINARY + " check"):
            stdout = json.dumps({
                "node_id": NODE, "version": OLD, "enrolled": True, "held_verifies": None,
            })
        elif command.startswith("systemctl show --property=ControlGroup"):
            stdout = "/system.slice/" + UNIT
        elif command.startswith("runuser -u netmon -- cat "):
            stdout = "populated 1\nfrozen 0"
        elif command == "uname -m":
            stdout = "x86_64"
        else:
            raise AssertionError(command)
        return CommandResult(args=[], returncode=0, stdout=stdout)

    conn.run.side_effect = run
    return cluster, client, conn


def test_preview_preserves_identity_and_only_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster, client, conn = _fixture(monkeypatch)
    result = upgrade.preview_relay_monitor_upgrade(cluster, client, conn, "relay")
    assert result.node_id == NODE and result.revision == 3
    assert (result.current_version, result.target_version) == (OLD, NEW)
    assert (result.current_sha256, result.target_sha256) == (OLD_SHA, NEW_SHA)
    assert result.realm_units == (UNIT,)
    client.node.assert_called()
    client.grant_enrollment.assert_not_called()
    client.grant_host_monitor_enrollment.assert_not_called()
    client.put_node.assert_not_called()
    assert {call[0] for call in conn.method_calls} == {"run"}
    commands = [call.args[0] for call in conn.run.call_args_list]
    assert all("restart" not in command and "install" not in command for command in commands)
    assert any("runuser -u netmon -- cat" in command for command in commands)


@pytest.mark.parametrize("prefix, stdout, returncode", [
    ("id -u", "1000", 0),
    ("for path", "/etc/netmon", 0),
    ("test -f", "1000:1000:755", 0),
    ("sha256sum /etc/systemd/system/netmon.service", "c" * 64, 0),
    ("systemctl show --all", "MainPID=0", 0),
    ("sha256sum /proc/456/exe", NEW_SHA, 0),
    ("/usr/local/bin/netmon check", '{"enrolled":false}', 0),
    ("systemctl show --property=ControlGroup", "/unexpected", 0),
    ("runuser -u netmon", "populated 0\nfrozen 0", 0),
    ("runuser -u netmon", "", 255),
])
def test_preview_refuses_foreign_or_unavailable_remote_evidence(
    monkeypatch: pytest.MonkeyPatch, prefix: str, stdout: str, returncode: int,
) -> None:
    cluster, client, conn = _fixture(monkeypatch)
    original = conn.run.side_effect

    def run(command: str, **kwargs: Any) -> CommandResult:
        if command.startswith(prefix):
            return CommandResult(args=[], returncode=returncode, stdout=stdout)
        return original(command, **kwargs)

    conn.run.side_effect = run
    with pytest.raises(ResourceReconcileError):
        upgrade.preview_relay_monitor_upgrade(cluster, client, conn, "relay")
    assert {call[0] for call in conn.method_calls} == {"run"}


def test_preview_refuses_existing_workload(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster, client, conn = _fixture(monkeypatch)
    client.node.return_value.revision = 3
    with pytest.raises(ResourceReconcileError, match="host-only"):
        upgrade.preview_relay_monitor_upgrade(cluster, client, conn, "relay")
    conn.run.assert_not_called()


@pytest.mark.parametrize("version, digest", [(OLD, NEW_SHA), (NEW, OLD_SHA), ("0.2.19", NEW_SHA)])
def test_preview_requires_distinct_supported_build(
    monkeypatch: pytest.MonkeyPatch, version: str, digest: str,
) -> None:
    cluster, client, conn = _fixture(monkeypatch)
    monkeypatch.setattr(upgrade, "agent_binary", lambda _arch: AgentBinary(b"binary", digest, version))
    with pytest.raises(ResourceReconcileError, match="distinct"):
        upgrade.preview_relay_monitor_upgrade(cluster, client, conn, "relay")


def test_preview_refuses_topology_change(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster, client, conn = _fixture(monkeypatch)
    review = Mock(side_effect=[(NODE, 3, (UNIT,)), (NODE, 4, (UNIT,))])
    monkeypatch.setattr(upgrade, "reviewed_relay_topology", review)
    with pytest.raises(ResourceReconcileError, match="changed"):
        upgrade.preview_relay_monitor_upgrade(cluster, client, conn, "relay")


@pytest.mark.parametrize("field", ["reported", "applied", "spec_sha256", "revision"])
def test_workload_fields_block_without_waiting(monkeypatch: pytest.MonkeyPatch, field: str) -> None:
    _, client, _ = _fixture(monkeypatch)
    pause = Mock()
    monkeypatch.setattr(upgrade.time, "sleep", pause)
    setattr(client.node.return_value, field, "private-value")
    with pytest.raises(ResourceReconcileError, match=field + " is set"):
        upgrade._status(client, NODE)
    pause.assert_not_called()


def test_stale_runtime_recovers(monkeypatch: pytest.MonkeyPatch) -> None:
    _, client, _ = _fixture(monkeypatch)
    pause = Mock()
    monkeypatch.setattr(upgrade.time, "sleep", pause)
    client.node.return_value.runtime_available.side_effect = [False, True]
    assert upgrade._status(client, NODE) is client.node.return_value
    pause.assert_called_once_with(5)


def test_capacity_wait_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    _, client, _ = _fixture(monkeypatch)
    pause = Mock()
    monkeypatch.setattr(upgrade.time, "sleep", pause)
    client.node.return_value.capacity.status = "unavailable"
    with pytest.raises(ResourceReconcileError, match="capacity=unavailable"):
        upgrade._status(client, NODE)
    assert pause.call_count == 18 and client.node.call_count == 19
