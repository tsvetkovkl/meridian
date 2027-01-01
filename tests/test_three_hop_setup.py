"""Guided setup uses the real draft store and topology compiler without deploying."""

from unittest.mock import Mock

import pytest

from meridian.cluster import ClusterConfig
from meridian.commands.three_hop import can_resume_chain, pick_chain
from meridian.compiler import compile_topology
from meridian.core.errors import LocalStateError
from meridian.servers import ServerEntry, ServerRegistry
from meridian.setup.runtime import SetupRuntime
from meridian.setup.three_hop import selected_chain
from tests.test_setup_wizard import _ScriptedIO, _services, _wizard


def servers(tmp_path):
    registry = ServerRegistry(tmp_path / "servers.json")
    registry.add(ServerEntry(host="198.51.100.30", name="relay", id="srv-relay", auth_state="validated"))
    return _services(tmp_path)


def answers(entry="", bridge=""):
    return [
        ("Which servers", "all"),
        ("Server layout", "three"),
        ("Relay server", "srv-relay"),
        ("Gateway and Control", "srv-control"),
        ("Country code", "NL"),
        ("WARP", ""),
        ("Refuse Russian", ""),
        ("Client entry", entry),
        ("Gateway to Exit", bridge),
        ("Domain for the control panel", ""),
        ("Name of this VPN", ""),
        ("Camouflage site", ""),
        ("Domain pointed at", ""),
        ("Telegram WEB proxy on", ""),
        ("Where should traffic go", ""),
        ("Add a rule", ""),
        ("Names of the people", ""),
    ]


@pytest.mark.parametrize("entry", ["", "xhttp"])
@pytest.mark.parametrize("bridge", ["", "xhttp"])
def test_guided_chain(tmp_path, entry, bridge):
    store, shelf, service = servers(tmp_path)
    io = _ScriptedIO([*answers(entry, bridge), ("Set this up now?", "")])
    assert _wizard(service, shelf, io).run() == "saved"
    assert "admin panel is public" in " ".join(io.output)
    intent = store.load().to_intent()
    assert selected_chain(intent) == ("srv-relay", "srv-control", "srv-exit")
    gateway = intent.routing_gateways[0]
    assert intent.harden and gateway.relay_only
    assert intent.delivery.client_routing == "ru-split"
    payloads = {r.logical_id: r.payload for r in compile_topology(intent).resources}
    assert f"endpoint:{gateway.id}:entry:direct" not in payloads
    relay = intent.transparent_relays[0]
    assert payloads[f"realm:{relay.id}:0"].target_server_ref == "srv-control"
    endpoint = payloads[f"endpoint:{relay.id}:{relay.protocol_path_ref}"]
    assert endpoint.address_server_ref == "srv-relay" and endpoint.workload_ref == gateway.id
    assert endpoint.reality_xhttp == bool(entry)
    assert intent.relay_destination(intent.transparent_relays[0])[0] == gateway
    assert gateway.bridge_transport == (bridge or "tcp")
    assert gateway.reality_xhttp == bool(entry)
    assert bool(gateway.reality_xhttp_path) == bool(entry)
    assert not can_resume_chain(intent, store.load())
    resume = _ScriptedIO([("Set this up now?", "yes"), ("Check IPv4", "no")])
    assert _wizard(service, shelf, resume).run() == "completed"
    draft = store.load()
    assert draft.to_intent() == intent
    assert can_resume_chain(intent, draft)
    assert not can_resume_chain(intent.model_copy(update={"forward_client_ips": True}), draft)
    assert not resume.answers


def test_manual_and_duplicate_hosts(tmp_path):
    _, shelf, _ = servers(tmp_path)
    prompt = Mock()
    prompt.choose.return_value = "manual"
    items = shelf.items()
    assert pick_chain(prompt, items) is None
    prompt.choose.return_value = "three"
    with pytest.raises(ValueError, match="distinct"):
        pick_chain(prompt, [items[0], items[1], items[2].model_copy(update={"host": items[0].host})])


def test_optional_mtu_uses_only_applied_adjacent_targets(tmp_path, monkeypatch):
    store, shelf, service = servers(tmp_path)
    io = _ScriptedIO([*answers(), ("Set this up now?", "")])
    assert _wizard(service, shelf, io).run() == "saved"
    draft = store.load()
    runtime = SetupRuntime(
        ServerRegistry(tmp_path / "servers.json"),
        cluster_loader=ClusterConfig,
        connection_builder=lambda entry: entry.host,
    )
    probe = Mock(side_effect=[Mock(status="passed"), ValueError(), Mock(status="warning"), Mock(status="passed")])
    monkeypatch.setattr("meridian.setup.runtime.check_path_mtu", probe)
    with pytest.raises(LocalStateError):
        runtime.chain_mtu(draft)
    probe.assert_not_called()
    plan = runtime.review(draft).plan
    applied = draft.model_copy(update={"applied_plan_hash": plan.plan_hash})
    assert [s for _, s in runtime.chain_mtu(applied)] == ["passed", "skipped", "warning", "passed"]
    relay, gateway, exit_host = ("198.51.100.30", "198.51.100.10", "198.51.100.20")
    assert [call.args for call in probe.call_args_list] == [
        (relay, gateway),
        (gateway, relay),
        (gateway, exit_host),
        (exit_host, gateway),
    ]


def test_interrupted_apply_repeats_panel_warning_and_preserves_choice(tmp_path):
    store, shelf, service = servers(tmp_path)
    io = _ScriptedIO([*answers("xhttp"), ("Set this up now?", "")])
    assert _wizard(service, shelf, io).run() == "saved"
    draft = store.load()
    service.mark_reviewed(compile_topology(draft.to_intent()).plan_hash)
    reviewed = store.load()
    assert can_resume_chain(draft.to_intent(), reviewed)
    again = _ScriptedIO([("", "")])
    assert _wizard(service, shelf, again).run() == "saved"
    assert "admin panel is public" in " ".join(again.output)
    assert store.load() == reviewed


def test_local_relay_rejected_before_connection(tmp_path, monkeypatch):
    store, shelf, service = servers(tmp_path)
    io = _ScriptedIO([*answers(), ("Set this up now?", "")])
    assert _wizard(service, shelf, io).run() == "saved"
    builder = Mock()
    runtime = SetupRuntime(
        ServerRegistry(tmp_path / "servers.json"), cluster_loader=ClusterConfig, connection_builder=builder
    )
    service.mark_reviewed(runtime.review(store.load()).review_hash)
    monkeypatch.setattr(ServerEntry, "runs_here", lambda self: self.id == "srv-relay")
    with pytest.raises(LocalStateError, match="remote Relay"):
        runtime.apply(store.load())
    builder.assert_not_called()
