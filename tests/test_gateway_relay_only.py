"""A relay-only gateway keeps its private data plane without a direct client endpoint."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from meridian.compiler import compile_topology
from meridian.compiler.models import (
    ClientEndpointPayload,
    FirewallRulePayload,
    NginxArtifactPayload,
    NodeWorkloadPayload,
    RealmHopPayload,
)
from meridian.core.setup import SetupDraft
from meridian.core.topology import RoutingGatewayIntent, SetupIntent
from meridian.reconciler.agent_spec import managed_inbounds
from meridian.setup.editor import add_relay_to_intent
from tests.support.topology import single_exit_intent


def _gateway_chain(*, colocated_control: bool = False) -> SetupIntent:
    intent = single_exit_intent(
        control="srv-gateway" if colocated_control else "srv-control",
        routing_gateways=[
            RoutingGatewayIntent(id="gateway-a", server_ref="srv-gateway", bridge_path_ref="reality-a"),
        ],
        access_profiles=[{"id": "smart-only", "grants": ["gateway:gateway-a"]}],
    )
    return add_relay_to_intent(
        intent, server_ref="srv-relay", title="relay-a", gateway_ref="gateway-a", listen_port=443
    )


def _relay_only(intent: SetupIntent) -> SetupIntent:
    data = intent.model_dump(mode="json")
    data["routing_gateways"][0]["relay_only"] = True
    return SetupIntent.model_validate(data)


@pytest.mark.parametrize("colocated_control", [False, True])
def test_relay_only_closes_direct_vpn_path_without_removing_control(colocated_control: bool) -> None:
    legacy = _gateway_chain(colocated_control=colocated_control)
    old = {resource.logical_id: resource.payload for resource in compile_topology(legacy).resources}
    assert "endpoint:gateway-a:entry:direct" in old
    assert "relay_only" not in legacy.model_dump()["routing_gateways"][0]

    intent = _relay_only(legacy)
    resources = {resource.logical_id: resource.payload for resource in compile_topology(intent).resources}
    assert "endpoint:gateway-a:entry:direct" not in resources
    endpoint = resources["endpoint:relay-a:reality-a"]
    assert isinstance(endpoint, ClientEndpointPayload)
    assert endpoint.address_server_ref == "srv-relay"
    assert endpoint.workload_ref == "gateway-a"
    assert endpoint.inbound_ref == "inbound:gateway-a:reality-a"
    assert endpoint.inbound_ref == old["endpoint:gateway-a:entry:direct"].inbound_ref

    hop = resources["realm:relay-a:0"]
    assert isinstance(hop, RealmHopPayload)
    assert hop.target_server_ref == "srv-gateway"
    assert any(
        isinstance(payload, FirewallRulePayload)
        and payload.server_ref == "srv-gateway"
        and payload.port == hop.target_port
        and payload.source_server_refs == ["srv-relay"]
        for payload in resources.values()
    )
    gateway = resources["workload:gateway-a"]
    assert isinstance(gateway, NodeWorkloadPayload)
    assert gateway.profile.inbounds[0].listen_address == "127.0.0.1"
    assert gateway.profile.routing_rules == old["workload:gateway-a"].profile.routing_rules

    public_ingress = [
        payload
        for payload in resources.values()
        if isinstance(payload, NginxArtifactPayload)
        and payload.server_ref == "srv-gateway"
        and payload.layer == "stream"
        and payload.listener_port == 443
    ]
    assert bool(public_ingress) == colocated_control
    assert not any(route.protocol == "reality" for artifact in public_ingress for route in artifact.routes)
    assert "control:service" in resources
    if not colocated_control:
        assert not any(
            isinstance(payload, FirewallRulePayload)
            and payload.server_ref == "srv-gateway"
            and payload.port == 443
            and not payload.source_server_refs
            for payload in resources.values()
        )


@pytest.mark.parametrize(
    ("changes", "message"),
    [({"transparent_relays": []}, "requires at least one relay"), ({"harden": False}, "requires server hardening")],
)
def test_relay_only_rejects_unsafe_topology(changes: dict[str, object], message: str) -> None:
    data = _relay_only(_gateway_chain()).model_dump(mode="json")
    data.update(changes)
    with pytest.raises(ValidationError, match=message):
        SetupIntent.model_validate(data)


def test_relay_only_survives_setup_draft_and_refuses_unsafe_role_reassignment() -> None:
    intent = _relay_only(_gateway_chain())
    draft = SetupDraft.from_intent(intent)
    assert SetupDraft.model_validate_json(draft.model_dump_json()).to_intent() == intent
    with pytest.raises(ValueError, match="reviewed fleet import"):
        draft.invalidate_from("roles")
    with pytest.raises(ValueError, match="reviewed fleet import"):
        draft.invalidate_from("servers")


@pytest.mark.parametrize("restart", [False, True])
def test_setup_entry_refuses_to_rebuild_an_existing_relay_only_gateway(tmp_home, monkeypatch, restart) -> None:
    import typer

    from meridian import config
    from meridian.cluster import ClusterConfig
    from meridian.commands import setup_v4

    fleet = ClusterConfig(topology_intent=_relay_only(_gateway_chain()))
    config.CLUSTER_CONFIG.touch()
    monkeypatch.setattr(ClusterConfig, "load", classmethod(lambda cls: fleet))
    monkeypatch.setattr(setup_v4, "SetupWizard", lambda **kwargs: pytest.fail("unsafe wizard was started"))
    with pytest.raises(typer.Exit) as exc:
        setup_v4.run(restart=restart, yes=True)
    assert exc.value.exit_code == 2


def test_reality_xhttp_changes_only_gateway_entry_and_relay_delivery() -> None:
    old_intent = _relay_only(_gateway_chain(colocated_control=True))
    data = old_intent.model_dump(mode="json")
    data["routing_gateways"][0].update(reality_xhttp=True, reality_xhttp_path="private-path")
    intent = SetupIntent.model_validate(data)
    old = {resource.logical_id: resource.payload for resource in compile_topology(old_intent).resources}
    new = {resource.logical_id: resource.payload for resource in compile_topology(intent).resources}

    assert set(new) == set(old)
    gateway = new["workload:gateway-a"]
    old_gateway = old["workload:gateway-a"]
    assert isinstance(gateway, NodeWorkloadPayload)
    assert isinstance(old_gateway, NodeWorkloadPayload)
    assert gateway.profile.inbounds[0].reality_xhttp
    assert gateway.profile.inbounds[0].path == "private-path"
    assert gateway.profile.inbounds[0].listen_address == "127.0.0.1"
    assert gateway.profile.inbounds[0].listen_port == old_gateway.profile.inbounds[0].listen_port
    assert gateway.profile.service_outbounds == old_gateway.profile.service_outbounds
    assert gateway.profile.routing_rules == old_gateway.profile.routing_rules
    assert managed_inbounds(gateway.profile)[0].flow == ""
    assert new["workload:exit-a"] == old["workload:exit-a"]
    assert new["realm:relay-a:0"] == old["realm:relay-a:0"]
    for logical_id, payload in old.items():
        if isinstance(payload, FirewallRulePayload | NginxArtifactPayload):
            assert new[logical_id] == payload

    endpoint = new["endpoint:relay-a:reality-a"]
    previous = old["endpoint:relay-a:reality-a"]
    assert isinstance(endpoint, ClientEndpointPayload)
    assert isinstance(previous, ClientEndpointPayload)
    assert endpoint.reality_xhttp
    assert endpoint.path == "/private-path"
    assert endpoint.protocol == "reality"
    assert endpoint.address_server_ref == previous.address_server_ref
    assert endpoint.public_port == previous.public_port
    assert endpoint.sni == previous.sni
    assert endpoint.inbound_ref == previous.inbound_ref
    assert endpoint.workload_ref == previous.workload_ref
    assert "XHTTP" in endpoint.remark
    assert "endpoint:gateway-a:entry:direct" not in new
    draft = SetupDraft.from_intent(intent)
    assert SetupDraft.model_validate_json(draft.model_dump_json()).to_intent() == intent


@pytest.mark.parametrize(
    "changes",
    [
        {"relay_only": False},
        {"reality_xhttp_path": ""},
        {"reality_xhttp": False},
        {"reality_xhttp_path": "../bad"},
    ],
)
def test_reality_xhttp_requires_a_private_gateway_and_valid_transport(changes: dict[str, object]) -> None:
    data = _relay_only(_gateway_chain()).model_dump(mode="json")
    data["routing_gateways"][0].update(reality_xhttp=True, reality_xhttp_path="private-path")
    data["routing_gateways"][0].update(changes)
    with pytest.raises(ValidationError):
        SetupIntent.model_validate(data)
