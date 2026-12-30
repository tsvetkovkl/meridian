"""Opt-in interactive lifecycle driver and read-only plan-wide peer MTU preflight.

Callers review all live peer transitions before persistence or mutation and use
per-route confirmation and fresh detached checks.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from meridian.compiler.models import PeerMtuPayload, ResourcePlan
from meridian.reconciler.peer_mtu_candidate import PeerMtuApplyCandidate
from meridian.reconciler.peer_mtu_identity import (
    peer_mtu_binding_payload,
    peer_mtu_logical_id,
    peer_mtu_previous_binding,
    peer_mtu_remote_id,
)
from meridian.reconciler.peer_mtu_retirement import PeerMtuRetirementCandidate
from meridian.reconciler.peer_route_control import Confirm
from meridian.reconciler.resources import (
    ResourceAction,
    ResourceApplyReceipt,
    ResourceObservation,
    ResourceReconcileError,
    build_resource_actions,
)
from meridian.reconciler.retirement import retired_bindings

if TYPE_CHECKING:
    from meridian.cluster import ClusterConfig, ManagedResourceBinding
    from meridian.ssh import ServerConnection


@dataclass(frozen=True)
class PeerMtuTransitionPreview:
    desired: tuple[tuple[str, str], ...]
    retiring: tuple[tuple[str, str], ...]


class PeerMtuLifecycleCandidate:
    """Combine the isolated drivers; preflight is never mutation authorization."""

    def __init__(
        self, fleet_id: str, connection_for: Callable[[str], ServerConnection],
        addresses: Mapping[str, str], confirm: Confirm,
    ) -> None:
        self.fleet_id = fleet_id
        self.addresses = dict(addresses)
        self.apply_candidate = PeerMtuApplyCandidate(fleet_id, connection_for, confirm)
        self.retirement_candidate = PeerMtuRetirementCandidate(fleet_id, connection_for, confirm)

    def _source(self, payload: PeerMtuPayload) -> None:
        if self.addresses.get(payload.server_ref) != str(payload.source_address):
            raise ResourceReconcileError("Peer MTU source SSH target differs from the saved reviewed address.")

    def _desired(self, payload: PeerMtuPayload) -> None:
        self._source(payload)
        if self.addresses.get(payload.peer_server_ref) != str(payload.peer_address):
            raise ResourceReconcileError("Peer MTU destination differs from the reviewed address.")

    def observe(self, action: ResourceAction, binding: ManagedResourceBinding | None) -> ResourceObservation:
        payload = action.resource.payload
        if not isinstance(payload, PeerMtuPayload):
            raise ResourceReconcileError("Peer MTU lifecycle received another resource kind.")
        self._desired(payload)
        return self.apply_candidate.observe(action, binding)

    def apply(self, action: ResourceAction, binding: ManagedResourceBinding | None) -> ResourceApplyReceipt:
        payload = action.resource.payload
        if not isinstance(payload, PeerMtuPayload):
            raise ResourceReconcileError("Peer MTU lifecycle received another resource kind.")
        self._desired(payload)
        print(
            f"Reviewed peer route: {payload.source_address} -> {payload.peer_address}; "
            f"MTU {payload.mtu}, MSS {payload.advmss}; review {payload.review_fingerprint}",
            file=sys.stderr, flush=True,
        )
        return self.apply_candidate.apply(action, binding)

    def retire(self, binding: ManagedResourceBinding) -> None:
        payload = peer_mtu_binding_payload(self.fleet_id, binding)
        self._source(payload)
        print(
            f"Retiring peer route: {payload.source_address} -> {payload.peer_address}; "
            f"MTU {payload.mtu}, MSS {payload.advmss}; review {payload.review_fingerprint}",
            file=sys.stderr, flush=True,
        )
        self.retirement_candidate.retire(binding)

    def preflight(self, plan: ResourcePlan, cluster: ClusterConfig) -> PeerMtuTransitionPreview:
        """Validate all identities and target addresses before any SSH observations."""
        from meridian.reconciler.resource_executor import inspection_generation, refuse_unresolved_pending_plan

        refuse_unresolved_pending_plan(plan, cluster)
        generation = inspection_generation(plan, cluster)
        if not self.fleet_id or cluster.fleet_id != self.fleet_id:
            raise ResourceReconcileError("Peer MTU requires an existing matching fleet identity.")
        desired = [
            action for action in build_resource_actions(plan, generation)
            if isinstance(action.resource.payload, PeerMtuPayload)
        ]
        retiring = [binding for binding in retired_bindings(plan, cluster) if binding.resource_kind == "peer_mtu"]
        live = [
            binding for binding in cluster.managed_bindings.values()
            if binding.resource_kind == "peer_mtu"
            and (binding.active or binding.generation > cluster.active_generation)
        ]
        # One actual /32 per source/destination address pair, irrespective of
        # logical aliases. A replacement must be retired in a separate plan.
        identities: dict[tuple[str, str], str] = {}

        def reserve(payload: PeerMtuPayload) -> None:
            key = (str(payload.source_address), str(payload.peer_address))
            remote_id = peer_mtu_remote_id(self.fleet_id, payload)
            if key in identities and identities[key] != remote_id:
                raise ResourceReconcileError("Peer MTU replacement or conflicting host route; retire first.")
            identities[key] = remote_id

        for binding in live:
            payload = peer_mtu_binding_payload(self.fleet_id, binding)
            self._source(payload)
            reserve(payload)
        for action in desired:
            payload = action.resource.payload
            assert isinstance(payload, PeerMtuPayload)
            self._desired(payload)
            if action.resource.logical_id != peer_mtu_logical_id(payload):
                raise ResourceReconcileError("Invalid peer MTU logical identity.")
            for ref, address in ((payload.server_ref, payload.source_address),
                                 (payload.peer_server_ref, payload.peer_address)):
                target = plan.deployment_contract.server_targets.get(ref)
                if target is None or str(target.host) != str(address):
                    raise ResourceReconcileError("Peer MTU deployment target differs from reviewed address.")
            reserve(payload)
        # SSH reads only after all local validation has passed.
        planned = []
        for action in desired:
            binding = peer_mtu_previous_binding(action, cluster)
            result = self.apply_candidate.observer.inspect(action, binding)
            if result.next_step == "refuse":
                raise ResourceReconcileError("Peer MTU preflight refused: " + " ".join(result.observation.mismatches))
            planned.append((action.resource.logical_id, result.next_step))
        removals = []
        for binding in retiring:
            result = self.retirement_candidate.observer.inspect(binding)
            removals.append((binding.logical_id, result.state))
        return PeerMtuTransitionPreview(tuple(planned), tuple(removals))
