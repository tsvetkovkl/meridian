"""Durable, directional peer MTU identity for receipts and eventual retirement."""

from __future__ import annotations

import ipaddress
import json
from typing import TYPE_CHECKING

from meridian.compiler.firewalls import stable_token
from meridian.compiler.models import PeerMtuPayload
from meridian.diagnostics.mtu_probe import peer_ipv4
from meridian.diagnostics.peer_route_status import managed_route_owner
from meridian.reconciler.resources import ResourceAction, ResourceReconcileError, payload_of

if TYPE_CHECKING:
    from meridian.cluster import ClusterConfig, ManagedResourceBinding


def peer_mtu_logical_id(payload: PeerMtuPayload) -> str:
    return "peer-mtu:" + stable_token(
        f"{payload.server_ref}|{payload.source_address}|{payload.peer_server_ref}|{payload.peer_address}"
    )


def peer_mtu_remote_id(fleet_id: str, payload: PeerMtuPayload) -> str:
    """Store enough reviewed identity to verify a route without the old plan."""
    source = ipaddress.IPv4Address(peer_ipv4(str(payload.source_address)))
    peer = ipaddress.IPv4Address(peer_ipv4(str(payload.peer_address)))
    if source == peer or source.is_reserved or peer.is_reserved or payload.advmss != payload.mtu - 40:
        raise ValueError("Inconsistent peer MTU identity.")
    owner = managed_route_owner(fleet_id, payload.server_ref, payload.peer_server_ref)
    return json.dumps(
        {"version": 1, "owner": owner, "payload": payload.model_dump(mode="json")},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    )


def peer_mtu_binding_payload(fleet_id: str, binding: ManagedResourceBinding) -> PeerMtuPayload:
    """Refuse incomplete, foreign or noncanonical saved identities before SSH."""
    try:
        if binding.resource_kind != "peer_mtu" or not 0 < len(binding.remote_id) <= 4096:
            raise ValueError("Invalid resource binding.")
        raw = json.loads(binding.remote_id)
        if not isinstance(raw, dict) or set(raw) != {"version", "owner", "payload"}:
            raise ValueError("Invalid saved identity.")
        payload = PeerMtuPayload.model_validate(raw["payload"])
        if (
            binding.remote_id != peer_mtu_remote_id(fleet_id, payload)
            or binding.server_ref != payload.server_ref
            or binding.logical_id != peer_mtu_logical_id(payload)
        ):
            raise ValueError("Saved identity does not match the fleet or direction.")
    except (ValueError, TypeError) as exc:
        raise ResourceReconcileError(
            "Saved peer MTU binding has invalid or incomplete directional identity."
        ) from exc
    return payload


def peer_mtu_previous_binding(action: ResourceAction, cluster: ClusterConfig) -> ManagedResourceBinding | None:
    """Carry live ownership across generations; never recreate a lost owned journal."""
    payload = payload_of(action, PeerMtuPayload)
    matches = [
        binding for binding in cluster.managed_bindings.values()
        if binding.logical_id == action.resource.logical_id
        and (binding.active or binding.generation > cluster.active_generation or binding.generation == action.generation)
    ]
    for binding in matches:
        if peer_mtu_binding_payload(cluster.fleet_id, binding) != payload:
            raise ResourceReconcileError("Existing peer MTU identity differs; retire it before changing the review.")
    return max(matches, key=lambda item: item.generation, default=None)
