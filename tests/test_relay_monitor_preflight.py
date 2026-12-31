from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from meridian.control.host_monitors import monitor_node_id
from meridian.control_artifacts import AgentBinary
from meridian.reconciler import relay_monitor_preflight as preflight
from meridian.reconciler.resources import ResourceReconcileError
from meridian.ssh import CommandResult


def _fixture() -> tuple[Any, Mock, Mock]:
    intent = {
        "control": {"server_ref": "gateway"},
        "routing_gateways": [{"server_ref": "gateway", "id": "gw"}],
        "exits": [{"server_ref": "exit", "id": "out"}],
        "transparent_relays": [{"hop_server_refs": ["relay"]}],
    }
    topology = Mock()
    topology.model_dump.return_value = intent
    plan_hash = "a" * 64
    cluster = SimpleNamespace(
        topology_intent=topology, fleet_id="fleet", active_generation=2, active_plan_hash=plan_hash,
        pending_generation=0, panel=SimpleNamespace(url="https://192.0.2.1"),
        managed_bindings={"hop": SimpleNamespace(
            logical_id="realm:relay", active=True, generation=2, server_ref="relay", resource_kind="realm_hop",
        )},
    )
    client = Mock()
    client.fence.return_value = SimpleNamespace(fleet_id="fleet", record=SimpleNamespace(
        fleet_id="fleet", generation=2, plan_hash=plan_hash, revision=3, lease_holder="",
    ))
    client.revision.return_value = SimpleNamespace(status="applied", plan_hash=plan_hash, intent=intent)
    client.node.return_value = None
    conn = Mock()

    def run(command: str, **_kwargs: Any) -> CommandResult:
        if command.startswith("for path"):
            return CommandResult(args=[], returncode=0, stdout="", stderr="")
        if command.startswith("systemctl show"):
            return CommandResult(args=[], returncode=0, stdout="not-found\n", stderr="")
        if command.startswith("systemctl is-active"):
            return CommandResult(args=[], returncode=0, stdout="active\n", stderr="")
        if command == "uname -m":
            return CommandResult(args=[], returncode=0, stdout="x86_64\n", stderr="")
        if command.startswith("curl "):
            return CommandResult(args=[], returncode=0, stdout="404", stderr="")
        raise AssertionError(command)

    conn.run.side_effect = run
    return cluster, client, conn


def test_preview_is_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster, client, conn = _fixture()
    monkeypatch.setattr(preflight, "agent_binary", lambda arch: AgentBinary(b"binary", "a" * 64, "test"))
    result = preflight.preview_relay_monitor(cluster, client, conn, "relay")
    assert result.node_id == monitor_node_id("relay")
    assert result.revision == 3 and result.https_status == "404"
    assert result.architecture == "x86_64"
    assert len(result.realm_units) == 1
    assert {call[0] for call in client.method_calls} == {"fence", "revision", "node"}
    assert {call[0] for call in conn.method_calls} == {"run"}


@pytest.mark.parametrize("issue", ["pending", "lease", "other_fleet", "existing_node", "wrong_role", "missing_hop"])
def test_preview_refuses_unreviewed_or_conflicting_state(issue: str) -> None:
    cluster, client, conn = _fixture()
    server = "relay"
    if issue == "pending":
        cluster.pending_generation = 3
    elif issue == "lease":
        client.fence.return_value.record.lease_holder = "another apply"
    elif issue == "other_fleet":
        client.fence.return_value.fleet_id = "other"
    elif issue == "existing_node":
        client.node.return_value = Mock()
    elif issue == "wrong_role":
        server = "gateway"
    elif issue == "missing_hop":
        cluster.managed_bindings.clear()
    with pytest.raises(ResourceReconcileError):
        preflight.preview_relay_monitor(cluster, client, conn, server)
    conn.run.assert_not_called()


@pytest.mark.parametrize("command_prefix, stdout, returncode", [
    ("for path", "/etc/netagent\n", 0),
    ("systemctl show", "loaded\n", 0),
    ("systemctl is-active", "failed\n", 3),
    ("curl ", "000", 60),
])
def test_preview_refuses_remote_conflict_or_untrusted_https(
    monkeypatch: pytest.MonkeyPatch, command_prefix: str, stdout: str, returncode: int,
) -> None:
    cluster, client, conn = _fixture()
    original = conn.run.side_effect

    def run(command: str, **kwargs: Any) -> CommandResult:
        if command.startswith(command_prefix):
            return CommandResult(args=[], returncode=returncode, stdout=stdout, stderr="")
        return original(command, **kwargs)

    conn.run.side_effect = run
    monkeypatch.setattr(preflight, "agent_binary", lambda arch: AgentBinary(b"binary", "a" * 64, "test"))
    with pytest.raises(ResourceReconcileError):
        preflight.preview_relay_monitor(cluster, client, conn, "relay")
    assert {call[0] for call in conn.method_calls} == {"run"}


@pytest.mark.parametrize("service_url, origin", [
    ("https://192.0.2.1", "https://192.0.2.1/"),
    ("https://192.0.2.1/private-prefix", "https://192.0.2.1/"),
    ("https://example.test:8443/private-prefix/", "https://example.test:8443/"),
    ("https://[2001:db8::1]/private-prefix", "https://[2001:db8::1]/"),
])
def test_probe_origin_omits_private_path(service_url: str, origin: str) -> None:
    assert preflight.relay_https_origin(service_url) == origin


@pytest.mark.parametrize("service_url", [
    "http://192.0.2.1/private-prefix", "https://user@192.0.2.1/private-prefix",
    "https://192.0.2.1:bad/private-prefix", "https://192.0.2.1/private-prefix?token=x",
    "https://192.0.2.1/private-prefix#secret", "https://[broken/private-prefix",
])
def test_probe_refuses_invalid_origin_without_disclosing_path(service_url: str) -> None:
    with pytest.raises(ResourceReconcileError) as error:
        preflight.relay_https_origin(service_url)
    assert "private-prefix" not in str(error.value)


def test_preview_never_passes_private_path_to_ssh(monkeypatch: pytest.MonkeyPatch) -> None:
    cluster, client, conn = _fixture()
    cluster.panel.url = "https://192.0.2.1/private-prefix"
    monkeypatch.setattr(preflight, "agent_binary", lambda arch: AgentBinary(b"binary", "a" * 64, "test"))
    result = preflight.preview_relay_monitor(cluster, client, conn, "relay")
    assert result.https_status == "404"
    commands = [call.args[0] for call in conn.run.call_args_list]
    assert all("private-prefix" not in command for command in commands)
    assert any(command.endswith("https://192.0.2.1/") for command in commands if command.startswith("curl "))
