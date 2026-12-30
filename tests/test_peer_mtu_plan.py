"""A reviewed directional peer route is a plan resource, not yet an applied route."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError

from meridian.cluster import ClusterConfig
from meridian.compiler import compile_topology
from meridian.compiler.errors import TopologyCompileError
from meridian.compiler.models import DeploymentContract, DeploymentTarget, PeerMtuPayload
from meridian.core.fleet_document import intent_changes, relabel_servers
from meridian.core.setup import SetupDraft
from meridian.core.topology import ControlPlaneIntent, SetupIntent
from meridian.reconciler.peer_mtu_identity import peer_mtu_binding_payload, peer_mtu_logical_id, peer_mtu_remote_id
from meridian.reconciler.resource_executor import _binding_from_receipt, execute_resource_plan, inspect_resource_plan
from meridian.reconciler.resources import ResourceApplyReceipt, ResourceObservation, ResourceReconcileError
from tests.support.topology import single_exit_intent

REQUEST = {
    "source_server_ref": "srv-exit",
    "peer_server_ref": "srv-control",
    "mtu": 1450,
    "review_fingerprint": "a" * 64,
}


def _intent(*routes: dict[str, object], **changes: object) -> SetupIntent:
    base = single_exit_intent(control=ControlPlaneIntent(server_ref="srv-control", backend="meridian"))
    return SetupIntent.model_validate({**base.model_dump(mode="json"), "peer_mtu": list(routes), **changes})


def _contract(peer: str = "198.51.100.1") -> DeploymentContract:
    return DeploymentContract(
        server_targets={
            "srv-control": DeploymentTarget(host=peer, user="root", port=22),
            "srv-exit": DeploymentTarget(host="198.51.100.2", user="root", port=22),
        },
        runtime_pins={"test": "v1"},
        renderer_contract="test",
    )


def test_empty_peer_mtu_preserves_legacy_plan() -> None:
    base = single_exit_intent(control=ControlPlaneIntent(server_ref="srv-control", backend="meridian"))
    assert "peer_mtu" not in base.model_dump(mode="json")
    assert compile_topology(base, deployment_contract=_contract()) == compile_topology(
        _intent(), deployment_contract=_contract()
    )


def test_peer_mtu_compiles_direction_and_roundtrips() -> None:
    intent = _intent(REQUEST)
    plan = compile_topology(intent, deployment_contract=_contract())
    routes = [resource for resource in plan.resources if resource.payload.kind == "peer_mtu"]
    assert len(routes) == 1
    route = routes[0]
    assert isinstance(route.payload, PeerMtuPayload)
    assert route.logical_id == peer_mtu_logical_id(route.payload)
    assert route.payload.server_ref == "srv-exit"
    assert route.payload.peer_server_ref == "srv-control"
    assert route.payload.source_address == "198.51.100.2"
    assert route.payload.peer_address == "198.51.100.1"
    assert route.payload.mtu == 1450
    assert route.payload.advmss == 1410
    assert route.payload.review_fingerprint == REQUEST["review_fingerprint"]
    assert "control:service" in route.dependencies
    assert len([dep for dep in route.dependencies if dep.startswith("baseline:")]) == 2
    assert SetupDraft.from_intent(intent).to_intent() == intent
    renamed = relabel_servers(intent, {"srv-exit": "exit", "srv-control": "gateway"})
    assert renamed.peer_mtu[0].source_server_ref == "exit"
    assert renamed.peer_mtu[0].peer_server_ref == "gateway"
    changes = intent_changes(_intent(), intent)
    assert len(changes) == 1
    assert "1450" in changes[0].after
    assert "srv-exit" in changes[0].after


@pytest.mark.parametrize(
    "changes",
    [
        {"source_server_ref": "srv-control"},
        {"peer_server_ref": "srv-unknown"},
        {"mtu": 1279},
        {"mtu": 1501},
        {"review_fingerprint": "not-reviewed"},
    ],
)
def test_peer_mtu_invalid_request(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _intent({**REQUEST, **changes})


def test_duplicate_and_unhardened_routes_rejected() -> None:
    with pytest.raises(ValidationError, match="Duplicate"):
        _intent(REQUEST, REQUEST)
    with pytest.raises(ValidationError, match="hardened"):
        _intent(REQUEST, harden=False)


def test_peer_mtu_requires_resolved_distinct_ipv4_addresses() -> None:
    with pytest.raises(TopologyCompileError, match="deployment addresses"):
        compile_topology(_intent(REQUEST))
    for peer in ("198.51.100.2", "2001:db8::1"):
        with pytest.raises(TopologyCompileError, match="IPv4|distinct"):
            compile_topology(_intent(REQUEST), deployment_contract=_contract(peer))


def test_reverse_direction_is_an_independent_order_insensitive_request() -> None:
    reverse = {
        **REQUEST, "source_server_ref": "srv-control", "peer_server_ref": "srv-exit", "review_fingerprint": "b" * 64
    }
    left = compile_topology(_intent(REQUEST, reverse), deployment_contract=_contract())
    right = compile_topology(_intent(reverse, REQUEST), deployment_contract=_contract())
    assert left == right
    assert len([resource for resource in left.resources if resource.payload.kind == "peer_mtu"]) == 2


def test_apply_refuses_before_fence_or_persistence() -> None:
    plan = compile_topology(_intent(REQUEST), deployment_contract=_contract())
    cluster, persist, fence = MagicMock(), MagicMock(), MagicMock()
    with pytest.raises(ResourceReconcileError, match="preview-only"):
        execute_resource_plan(plan, cluster, {}, persist=persist, fence=fence)
    assert not cluster.mock_calls
    persist.assert_not_called()
    assert not fence.mock_calls


def test_plan_observes_peer_mtu_without_registering_mutation_driver() -> None:
    plan = compile_topology(_intent(REQUEST), deployment_contract=_contract())
    cluster = ClusterConfig(fleet_id="fleet-one")
    observation = ResourceObservation(exists=False, mismatches=["No route"])
    observer = MagicMock(return_value=observation)
    result = inspect_resource_plan(plan, cluster, {}, observe_peer_mtu=observer)
    peer = next(row for row in result.inspections if row.action.resource.payload.kind == "peer_mtu")
    observer.assert_called_once_with(peer.action, None)
    assert peer.observation == observation
    assert not peer.converged and not peer.error
    assert not cluster.managed_bindings and not cluster.action_checkpoints and not cluster.pending_generation


def test_plan_peer_mtu_unavailable_does_not_look_like_absent_route() -> None:
    plan = compile_topology(_intent(REQUEST), deployment_contract=_contract())
    cluster = ClusterConfig(fleet_id="fleet-one")
    for callback in (None, MagicMock(side_effect=ResourceReconcileError("SSH unavailable"))):
        result = inspect_resource_plan(plan, cluster, {}, observe_peer_mtu=callback)
        peer = next(row for row in result.inspections if row.action.resource.payload.kind == "peer_mtu")
        assert peer.error and peer.observation is None and not peer.converged


def test_peer_mtu_post_apply_receipt_preserves_source_for_observation() -> None:
    plan = compile_topology(_intent(REQUEST), deployment_contract=_contract())
    cluster = ClusterConfig(fleet_id="fleet-one")
    result = inspect_resource_plan(plan, cluster, {}, observe_peer_mtu=MagicMock(
        return_value=ResourceObservation(exists=False)
    ))
    action = next(row.action for row in result.inspections if row.action.resource.payload.kind == "peer_mtu")
    payload = action.resource.payload
    assert isinstance(payload, PeerMtuPayload)
    receipt = ResourceApplyReceipt(remote_id=peer_mtu_remote_id("fleet-one", payload))
    binding = _binding_from_receipt(action, None, receipt)
    assert binding is not None and binding.server_ref == payload.server_ref
    assert peer_mtu_binding_payload("fleet-one", binding) == payload
