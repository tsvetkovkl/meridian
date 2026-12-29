"""Reviewed gateway-to-exit XHTTP Reality changes only the private data plane."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from meridian.compiler import compile_topology
from meridian.compiler.models import ConfigProfilePayload, NodeWorkloadPayload, ServiceOutboundSpec
from meridian.core.fleet_document import intent_changes
from meridian.core.setup import SetupDraft
from meridian.core.topology import RoutingGatewayIntent, SetupIntent
from meridian.reconciler.agent_spec import build_node_spec, managed_inbounds
from meridian.reconciler.workloads import LocalRealityKeyFactory
from meridian.setup.editor import add_relay_to_intent
from meridian.xray_workload import ServiceRouteCredential, bridge_client_uuid
from tests.support.topology import single_exit_intent


def _intent(*, entry_xhttp: bool = True, bridge_xhttp: bool = False) -> SetupIntent:
    base = single_exit_intent(
        routing_gateways=[RoutingGatewayIntent(id="gateway-a", server_ref="srv-gateway", bridge_path_ref="reality-a")],
    )
    base = add_relay_to_intent(
        base, server_ref="srv-relay", title="relay-a", gateway_ref="gateway-a", listen_port=443
    )
    data = base.model_dump(mode="json")
    data["routing_gateways"][0].update(
        relay_only=True,
        reality_xhttp=entry_xhttp,
        reality_xhttp_path="entry-path" if entry_xhttp else "",
        bridge_transport="xhttp" if bridge_xhttp else "tcp",
    )
    return SetupIntent.model_validate(data)


def _profiles(intent: SetupIntent) -> tuple[ConfigProfilePayload, ConfigProfilePayload]:
    profiles = {
        resource.payload.profile.workload_id: resource.payload.profile
        for resource in compile_topology(intent).resources
        if isinstance(resource.payload, NodeWorkloadPayload)
    }
    return profiles["gateway-a"], profiles["exit-a"]


@pytest.mark.parametrize("entry_xhttp", [False, True])
def test_bridge_transport_changes_only_the_two_workloads(entry_xhttp: bool) -> None:
    old_intent = _intent(entry_xhttp=entry_xhttp)
    new_intent = _intent(entry_xhttp=entry_xhttp, bridge_xhttp=True)
    old = {r.logical_id: r.payload for r in compile_topology(old_intent).resources}
    new = {r.logical_id: r.payload for r in compile_topology(new_intent).resources}
    assert old.keys() == new.keys()
    assert {key for key in old if old[key] != new[key]} == {"workload:gateway-a", "workload:exit-a"}

    gateway, exit_ = _profiles(new_intent)
    old_gateway, old_exit = _profiles(old_intent)
    assert gateway.inbounds == old_gateway.inbounds
    assert gateway.routing_rules == old_gateway.routing_rules
    assert [i for i in exit_.inbounds if i.purpose != "bridge"] == [
        i for i in old_exit.inbounds if i.purpose != "bridge"
    ]
    edge, old_edge = gateway.service_outbounds[0], old_gateway.service_outbounds[0]
    bridge = next(i for i in exit_.inbounds if i.purpose == "bridge")
    old_bridge = next(i for i in old_exit.inbounds if i.purpose == "bridge")
    assert edge.reality_xhttp and bridge.reality_xhttp
    assert edge.path == bridge.path and edge.path
    assert edge.model_copy(update={"reality_xhttp": False, "path": ""}) == old_edge
    assert bridge.model_copy(update={"reality_xhttp": False, "path": ""}) == old_bridge
    assert "bridge_transport" not in old_intent.model_dump()["routing_gateways"][0]
    assert SetupDraft.from_intent(new_intent).to_intent() == new_intent
    changes = intent_changes(old_intent, new_intent)
    assert [(c.field, c.before, c.after) for c in changes] == [("bridge_transport", "tcp", "xhttp")]
    rollback = new_intent.model_dump(mode="json")
    rollback["routing_gateways"][0]["bridge_transport"] = "tcp"
    assert SetupIntent.model_validate(rollback) == old_intent


@pytest.mark.parametrize(
    "update",
    [{"relay_only": False}, {"bridge_transport": "unsupported"}],
)
def test_bridge_transport_refuses_invalid_gateway_roles(update: dict[str, Any]) -> None:
    data = _intent(bridge_xhttp=True).model_dump(mode="json")
    data["routing_gateways"][0].update(update)
    with pytest.raises(ValueError):
        SetupIntent.model_validate(data)


def test_bridge_transport_refuses_legacy_backend_and_unhardened_fleet() -> None:
    data = _intent(bridge_xhttp=True).model_dump(mode="json")
    data["control"]["backend"] = "remnawave"
    with pytest.raises(ValueError, match="Meridian control backend"):
        SetupIntent.model_validate(data)
    data["control"]["backend"] = "meridian"
    data["harden"] = False
    with pytest.raises(ValueError, match="requires server hardening"):
        SetupIntent.model_validate(data)


@pytest.mark.parametrize(
    "fields",
    [{"reality_xhttp": True, "path": ""}, {"reality_xhttp": True, "path": "../bad"}, {"path": "unexpected"}],
)
def test_service_outbound_validates_transport_path(fields: dict[str, Any]) -> None:
    gateway, _ = _profiles(_intent())
    with pytest.raises(ValueError):
        ServiceOutboundSpec.model_validate(gateway.service_outbounds[0].model_dump() | fields)


def _configs(*, xhttp: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    gateway, exit_ = _profiles(_intent(bridge_xhttp=xhttp))
    keys = LocalRealityKeyFactory()("srv-exit")
    gateway_keys = LocalRealityKeyFactory()("srv-gateway")
    edge = gateway.service_outbounds[0]
    credentials = {
        edge.edge_id: ServiceRouteCredential(
            address="198.51.100.10",
            vless_uuid=bridge_client_uuid(keys, edge.target_inbound_ref),
            public_key=keys.public_key,
            short_id=keys.short_id,
        )
    }
    gateway_spec = build_node_spec(gateway, gateway_keys, credentials, arch="x86_64")
    exit_spec = build_node_spec(exit_, keys, arch="x86_64")
    bridge_tag = next(i.tag for i in exit_.inbounds if i.purpose == "bridge")
    assert all(inbound.tag != bridge_tag for inbound in managed_inbounds(exit_))
    gateway_config = next(item for item in gateway_spec.resources if item.id == "core-config").config
    exit_config = next(item for item in exit_spec.resources if item.id == "core-config").config
    outbound = next(item for item in gateway_config["outbounds"] if item["tag"] == edge.tag)
    bridge = next(item for item in exit_config["inbounds"] if item["tag"] == bridge_tag)
    user = outbound["settings"]["vnext"][0]["users"][0]
    client = bridge["settings"]["clients"][0]
    assert len(bridge["settings"]["clients"]) == 1
    assert user["id"] == client["id"]
    assert user["flow"] == client["flow"] == ("" if xhttp else "xtls-rprx-vision")
    for stream in (outbound["streamSettings"], bridge["streamSettings"]):
        assert stream["security"] == "reality"
        assert stream["network"] == ("xhttp" if xhttp else "tcp")
        if xhttp:
            assert stream["xhttpSettings"] == {"mode": "packet-up", "path": "/" + edge.path}
        else:
            assert "xhttpSettings" not in stream
    return gateway_config, exit_config


@pytest.mark.parametrize("xhttp", [False, True])
def test_bridge_node_configs_agree_on_credentials_transport_and_flow(xhttp: bool) -> None:
    _configs(xhttp=xhttp)


def test_xhttp_bridge_configs_pass_pinned_xray_validation(xray_binary: Path, tmp_path: Path) -> None:
    for name, config in zip(("gateway", "exit"), _configs(xhttp=True), strict=True):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        result = subprocess.run(
            [str(xray_binary), "run", "-test", "-c", str(path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
