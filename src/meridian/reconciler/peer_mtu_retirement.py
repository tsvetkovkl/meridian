"""Read-only preflight for retiring a saved peer MTU binding.

No production retirement driver is registered. A future detached deletion worker
must revalidate this exact evidence under the peer journal lock before disabling
restoration or deleting anything.
"""

from __future__ import annotations

import hashlib
import json
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from meridian.compiler.models import PeerMtuPayload, canonical_hash
from meridian.diagnostics.peer_route_status import REMOTE_STATUS, classify_status, managed_route_owner
from meridian.reconciler.peer_mtu_identity import peer_mtu_binding_payload
from meridian.reconciler.peer_route_journal import PeerRouteJournal
from meridian.reconciler.peer_route_worker_bundle import worker_bundle
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT
from meridian.reconciler.resources import ResourceReconcileError
from meridian.reconciler.server_evidence import require_successful_evidence

if TYPE_CHECKING:
    from meridian.cluster import ManagedResourceBinding
    from meridian.ssh import ServerConnection


@dataclass(frozen=True)
class PeerMtuRetirementReview:
    payload: PeerMtuPayload
    state: Literal["absent", "reviewed"]
    restore: Literal["enabled", "disabled"]
    evidence_hash: str
    journal: PeerRouteJournal | None


class PeerMtuRetirementObserver:
    """Use saved route identity; the destination need not still be in topology."""

    def __init__(self, fleet_id: str, connection_for: Callable[[str], ServerConnection]) -> None:
        self.fleet_id = fleet_id
        self.connection_for = connection_for

    def inspect(self, binding: ManagedResourceBinding) -> PeerMtuRetirementReview:
        payload = peer_mtu_binding_payload(self.fleet_id, binding)
        source, peer = str(payload.source_address), str(payload.peer_address)
        owner = managed_route_owner(self.fleet_id, payload.server_ref, payload.peer_server_ref)
        try:
            conn = self.connection_for(payload.server_ref)
            observed = conn.run(
                shlex.join(("python3", "-I", "-c", REMOTE_STATUS, peer, "--restore-unit")), timeout=25,
            )
        except Exception as exc:
            raise ResourceReconcileError("Peer MTU retirement evidence unavailable; no change authorized.") from exc
        require_successful_evidence(binding.logical_id, observed, "inspect peer route retirement")
        try:
            status = classify_status(
                observed.stdout, source=source, peer=peer, owner=owner,
                bundle_hash=hashlib.sha256(worker_bundle()).hexdigest(),
                unit_hash=hashlib.sha256(RESTORE_UNIT.encode()).hexdigest(),
            )
            raw = json.loads(observed.stdout)
            record = PeerRouteJournal.decode(raw["record"].encode()) if raw["record"] is not None else None
        except (ValueError, TypeError) as exc:
            raise ResourceReconcileError("Invalid or incomplete peer route retirement evidence.") from exc

        if status.worker != "artifact contents match" or status.restore not in ("enabled", "disabled"):
            raise ResourceReconcileError("Peer MTU retirement requires verified worker and inactive restore unit.")
        restore = "enabled" if status.restore == "enabled" else "disabled"
        if status.state == "unmanaged" and record is None and restore == "disabled":
            return PeerMtuRetirementReview(payload, "absent", restore, canonical_hash(raw), None)

        if status.state not in ("committed", "restore-pending", "drift", "failed", "retiring") or record is None:
            raise ResourceReconcileError(f"Peer MTU retirement refused: {status.state}. {status.detail}")
        if (
            record.review.mtu != payload.mtu
            or record.review.advmss != payload.advmss
            or record.review.fingerprint != payload.review_fingerprint
        ):
            raise ResourceReconcileError("Peer MTU retirement refused: saved MTU, MSS or review fingerprint differs.")
        return PeerMtuRetirementReview(payload, "reviewed", restore, canonical_hash(raw), record)
