"""Observation-only peer MTU plan adapter; deliberately not an apply driver."""

from __future__ import annotations

import hashlib
import json
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from meridian.compiler.models import PeerMtuPayload, canonical_hash
from meridian.diagnostics.peer_route_review import RouteReviewRefused, review_peer_route, route_snapshot_command
from meridian.diagnostics.peer_route_status import REMOTE_STATUS, classify_status, managed_route_owner
from meridian.reconciler.peer_mtu_identity import peer_mtu_binding_payload, peer_mtu_logical_id, peer_mtu_remote_id
from meridian.reconciler.peer_route_journal import PeerRouteJournal
from meridian.reconciler.peer_route_worker_bundle import worker_bundle
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT
from meridian.reconciler.resources import (
    ResourceAction,
    ResourceObservation,
    ResourceReconcileError,
    payload_of,
    postcondition_key,
)

if TYPE_CHECKING:
    from meridian.cluster import ManagedResourceBinding
    from meridian.ssh import ServerConnection


@dataclass(frozen=True)
class PeerMtuInspection:
    """A positive preflight classification, separate from the plan's display messages."""

    observation: ResourceObservation
    next_step: Literal["stage", "install-worker", "already-committed", "refuse"]


class PeerMtuObserver:
    """Compare reviewed intent with current, directional, fleet-owned route evidence."""

    def __init__(self, fleet_id: str, connection_for: Callable[[str], ServerConnection]) -> None:
        self.fleet_id = fleet_id
        self.connection_for = connection_for

    def observe(
        self,
        action: ResourceAction,
        binding: ManagedResourceBinding | None,
    ) -> ResourceObservation:
        return self.inspect(action, binding).observation

    def inspect(
        self,
        action: ResourceAction,
        binding: ManagedResourceBinding | None,
    ) -> PeerMtuInspection:
        from meridian.reconciler.server_evidence import require_successful_evidence

        payload = payload_of(action, PeerMtuPayload)
        source, peer = str(payload.source_address), str(payload.peer_address)
        owner = managed_route_owner(self.fleet_id, payload.server_ref, payload.peer_server_ref)
        try:
            remote_id = peer_mtu_remote_id(self.fleet_id, payload)
        except ValueError as exc:
            raise ResourceReconcileError("Reviewed peer MTU identity is invalid.") from exc
        if action.resource.logical_id != peer_mtu_logical_id(payload):
            raise ResourceReconcileError("Reviewed peer MTU logical identity is invalid.")
        if binding is not None and peer_mtu_binding_payload(self.fleet_id, binding) != payload:
            raise ResourceReconcileError("Saved peer MTU binding does not match the reviewed directional identity.")
        conn = self.connection_for(payload.server_ref)
        observed = conn.run(
            shlex.join(("python3", "-I", "-c", REMOTE_STATUS, peer, "--restore-unit")), timeout=25,
        )
        require_successful_evidence(action.resource.logical_id, observed, "inspect peer route ownership")
        try:
            status = classify_status(
                observed.stdout, source=source, peer=peer, owner=owner,
                bundle_hash=hashlib.sha256(worker_bundle()).hexdigest(),
                unit_hash=hashlib.sha256(RESTORE_UNIT.encode()).hexdigest(),
            )
            raw = json.loads(observed.stdout)
            record = (
                PeerRouteJournal.decode(raw["record"].encode())
                if raw["record"] is not None and status.state != "conflict" else None
            )
        except (ValueError, TypeError) as exc:
            raise ResourceReconcileError("Invalid or incomplete peer MTU observation.") from exc
        if status.inconclusive:
            raise ResourceReconcileError("Peer route restore enablement evidence is unavailable.")

        mismatches: list[str] = []
        next_step: Literal["stage", "install-worker", "already-committed", "refuse"] = "refuse"
        projection: dict[str, object] = {
            "state": status.state, "worker": status.worker, "restore": status.restore,
            "review": record.review.fingerprint if record else None,
        }
        if status.state == "unmanaged":
            mismatches.append(f"No managed peer route; requested MTU {payload.mtu}, MSS {payload.advmss}.")
            if status.worker == "not installed":
                mismatches.append("Worker is not installed.")
            if status.healthy:
                snapshot = conn.run(route_snapshot_command(peer), timeout=20, sudo=False)
                require_successful_evidence(action.resource.logical_id, snapshot, "review absent peer route")
                try:
                    fresh = review_peer_route(snapshot.stdout, peer, payload.mtu)
                except RouteReviewRefused as exc:
                    mismatches.append(f"New route review refused: {exc}")
                except (ValueError, TypeError) as exc:
                    raise ResourceReconcileError("Complete IPv4 route review evidence is unavailable.") from exc
                else:
                    projection["fresh_review"] = fresh.fingerprint
                    if fresh.source == source and fresh.fingerprint == payload.review_fingerprint:
                        mismatches.append("Current route review matches the requested fingerprint.")
                        next_step = "install-worker" if status.worker == "not installed" else "stage"
                    else:
                        mismatches.append("Route review has changed; obtain a fresh preview.")
        elif status.state != "committed":
            mismatches.append(f"{status.state.upper()}: {status.detail}")
        elif record is not None:
            if record.review.mtu != payload.mtu or record.review.advmss != payload.advmss:
                mismatches.append(
                    f"Observed MTU {record.review.mtu}, MSS {record.review.advmss}; "
                    f"requested MTU {payload.mtu}, MSS {payload.advmss}."
                )
            if record.review.fingerprint != payload.review_fingerprint:
                mismatches.append("Committed route review does not match the requested fingerprint.")
        if not status.healthy:
            mismatches.append(f"Worker: {status.worker}. Boot restore: {status.restore}.")

        matches = status.state == "committed" and record is not None and status.healthy and not mismatches
        if binding is not None and status.state == "unmanaged":
            # A known binding without a journal may be interrupted retirement or lost
            # ownership evidence. Never turn that into a fresh creation automatically.
            mismatches.append("Saved binding has no remote ownership journal; inspect before staging.")
            next_step = "refuse"
        if matches:
            next_step = "already-committed"
        return PeerMtuInspection(
            observation=ResourceObservation(
                exists=status.state != "unmanaged",
                observed_hash=action.expected_hash if matches else canonical_hash(projection),
                remote_id=remote_id if matches else "",
                # PlanBuilder adds an explicit exists postcondition to the
                # compiled resource. Only attest it after full ownership,
                # route, fingerprint, artifact and restore verification.
                satisfied_postconditions=(
                    [postcondition_key("exists", action.resource.logical_id)] if matches else []
                ),
                mismatches=mismatches,
            ),
            next_step=next_step,
        )
