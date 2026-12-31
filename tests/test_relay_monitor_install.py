"""A DEV install uses only dedicated monitor files and waits for capacity evidence."""

from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from meridian.control.client import ControlServiceNotFound
from meridian.control_artifacts import AgentBinary
from meridian.reconciler import relay_monitor_install as installer
from meridian.reconciler.relay_monitor_preflight import RelayMonitorPreview
from meridian.reconciler.resources import ResourceReconcileError
from meridian.ssh import CommandResult
from tests.support.control_service import FLEET_ID


def _fixture(monkeypatch: pytest.MonkeyPatch) -> tuple[Mock, Mock, Mock, RelayMonitorPreview]:
    preview = RelayMonitorPreview(
        "srv-relay", "hostmon-dca4ba0f91d936f7c8a874a6", 3, "x86_64", "0.2.20", "a" * 64,
        ("netfwd-example.service",), "403",
    )
    cluster = Mock()
    cluster.fleet_id = FLEET_ID
    cluster.panel.url = "https://192.0.2.1/private-prefix"
    client = Mock()
    client.fleet_authority.return_value = SimpleNamespace(ca_sha256="b" * 64)
    client.grant_host_monitor_enrollment.return_value = SimpleNamespace(
        node_id=preview.node_id, ca_sha256="b" * 64, enrollment_token="x" * 43,
        token_expires_at="2027-01-01T00:00:00Z",
    )
    status = Mock(
        node_id=preview.node_id, agent_version=preview.agent_version, revision=None, spec_sha256=None,
        applied=None, reported=None, failed=[], capacity=SimpleNamespace(status="current"),
        runtime=SimpleNamespace(versions=SimpleNamespace(xray=None)),
    )
    status.runtime_available.return_value = True
    client.node.return_value = status
    conn = Mock()

    def run(command: str, **_kwargs: Any) -> CommandResult:
        if command.startswith("getent "):
            return CommandResult(args=[], returncode=2)
        if command.startswith("sha256sum "):
            return CommandResult(args=[], returncode=0, stdout="a" * 64 + "  /usr/local/bin/netmon\n")
        if command.startswith("systemctl is-active ") and not command.startswith("systemctl is-active --quiet"):
            return CommandResult(args=[], returncode=0, stdout="active\n")
        return CommandResult(args=[], returncode=0)

    conn.run.side_effect = run
    conn.put_bytes.return_value = conn.put_text.return_value = CommandResult(args=[], returncode=0)
    monkeypatch.setattr(installer, "preview_relay_monitor", lambda *_args: preview)
    monkeypatch.setattr(installer, "agent_binary", lambda _arch: AgentBinary(b"binary", "a" * 64, "0.2.20"))
    return cluster, client, conn, preview


def test_install_monitor_with_private_state_and_no_realm_mutations(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster, client, conn, preview = _fixture(monkeypatch)
    installed = installer.install_relay_monitor(cluster, client, conn, preview, sleep=lambda _: None)
    assert installed.capacity_status == "current"
    client.grant_host_monitor_enrollment.assert_called_once_with(preview.node_id, preview.revision)
    client.grant_enrollment.assert_not_called()
    unit = installer.render_monitor_unit()
    assert "DynamicUser=yes" in unit and "CapabilityBoundingSet=\n" in unit and "ProtectSystem=strict" in unit
    assert {call.args[0] for call in conn.put_text.call_args_list} == {
        installer.BOOTSTRAP, installer.MONITOR_UNIT_PATH,
    }
    assert conn.put_text.call_args_list[0].kwargs["sensitive"] is True
    commands = [call.args[0] for call in conn.run.call_args_list]
    assert all("private-prefix" not in command for command in commands)
    assert all("restart" not in command for command in commands)
    assert commands.count("systemctl daemon-reload && systemctl start netmon.service") == 1
    assert commands.count("systemctl enable netmon.service") == 1


def test_old_control_service_never_causes_host_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster, client, conn, preview = _fixture(monkeypatch)
    client.grant_host_monitor_enrollment.side_effect = ControlServiceNotFound("unsupported endpoint")
    with pytest.raises(ResourceReconcileError, match="update it"):
        installer.install_relay_monitor(cluster, client, conn, preview)
    conn.put_bytes.assert_not_called()
    conn.put_text.assert_not_called()
    assert all(call.args[0].startswith("getent ") for call in conn.run.call_args_list)
    client.grant_enrollment.assert_not_called()


def test_no_enable_when_capacity_never_arrives(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster, client, conn, preview = _fixture(monkeypatch)
    client.node.return_value.capacity.status = "unavailable"
    with pytest.raises(ResourceReconcileError, match="not been enabled"):
        installer.install_relay_monitor(cluster, client, conn, preview, sleep=lambda _: None)
    assert not any(call.args[0].startswith("systemctl enable") for call in conn.run.call_args_list)
