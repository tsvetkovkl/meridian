"""Peer-MTU apply adapter requiring explicit bounded confirmation.

Only the existing detached worker may change a route; first-install only
publishes inactive artifacts. The interactive lifecycle separately handles removal.
"""

from __future__ import annotations

import shlex
from collections.abc import Callable
from subprocess import CompletedProcess
from typing import TYPE_CHECKING

from meridian.compiler.models import PeerMtuPayload
from meridian.diagnostics.peer_route_status import managed_route_owner
from meridian.reconciler.peer_mtu_identity import peer_mtu_remote_id
from meridian.reconciler.peer_mtu_install_adapter import PeerMtuWorkerInstaller
from meridian.reconciler.peer_mtu_observer import PeerMtuObserver
from meridian.reconciler.peer_route_control import Confirm, PeerRouteControl
from meridian.reconciler.resources import (
    ResourceAction,
    ResourceApplyReceipt,
    ResourceObservation,
    ResourceReconcileError,
    UnresolvedResourceMutation,
    observation_converges,
    observation_shortfall,
    payload_of,
)

if TYPE_CHECKING:
    from meridian.cluster import ManagedResourceBinding
    from meridian.ssh import ServerConnection


class PeerMtuApplyCandidate:
    """Stage an absent, freshly reviewed route; never replace or auto-confirm one."""

    def __init__(
        self,
        fleet_id: str,
        connection_for: Callable[[str], ServerConnection],
        confirm: Confirm,
    ) -> None:
        self.fleet_id = fleet_id
        self.connection_for = connection_for
        self.confirm = confirm
        self.observer = PeerMtuObserver(fleet_id, connection_for)

    def observe(self, action: ResourceAction, binding: ManagedResourceBinding | None) -> ResourceObservation:
        return self.observer.observe(action, binding)

    def apply(self, action: ResourceAction, binding: ManagedResourceBinding | None) -> ResourceApplyReceipt:
        payload = payload_of(action, PeerMtuPayload)
        owner = managed_route_owner(self.fleet_id, payload.server_ref, payload.peer_server_ref)
        preflight = self.observer.inspect(action, binding)
        remote_id = peer_mtu_remote_id(self.fleet_id, payload)
        if preflight.next_step == "already-committed" and observation_converges(action, preflight.observation):
            return ResourceApplyReceipt(remote_id=remote_id)
        if preflight.next_step == "install-worker":
            # Only a fresh absent-route review can authorize first-install. Do not
            # stage on the basis of installer stdout: re-read hashes, unit and review.
            PeerMtuWorkerInstaller(self.connection_for(payload.server_ref)).install()
            preflight = self.observer.inspect(action, binding)
        if preflight.next_step != "stage":
            raise ResourceReconcileError(
                "Peer MTU stage refused: " + (
                    " ".join(preflight.observation.mismatches)
                    or observation_shortfall(action, preflight.observation)
                    or "preflight did not authorize staging"
                ),
                hint="Inspect the owned route and worker; obtain a fresh review if needed. No route changed.",
            )
        conn = self.connection_for(payload.server_ref)

        def run(argv: tuple[str, ...], timeout: int) -> CompletedProcess[str]:
            result = conn.run(shlex.join(argv), timeout=timeout, retries=1)
            return CompletedProcess(argv, result.returncode, result.stdout, result.stderr)

        control = PeerRouteControl(run, str(payload.source_address), str(payload.peer_address), owner)
        try:
            # The worker independently checks the review again and arms rollback before adding.
            confirmed = control.apply(payload.mtu, payload.review_fingerprint, self.confirm)
        except Exception as exc:
            # Deliberately not UnknownResourceOutcome: the generic executor may retry
            # that exception automatically. A route mutation must be inspected first.
            raise UnresolvedResourceMutation(
                "Peer MTU operation interrupted or not verified; inspect before retrying.",
                hint="A pending stage expires independently; a committed route may remain.",
            ) from exc
        if not confirmed:
            raise UnresolvedResourceMutation(
                "Peer MTU stage not confirmed; independent rollback remains armed.",
                hint="Wait for rollback and inspect the route before reviewing again.",
            )
        try:
            observed = self.observe(action, binding)
        except Exception as exc:
            raise UnresolvedResourceMutation(
                "Peer MTU commit evidence unavailable; inspect before retrying.",
                hint="A committed route may remain.",
            ) from exc
        if not observation_converges(action, observed) or observed.remote_id != remote_id:
            raise UnresolvedResourceMutation(
                "Peer MTU commit or boot restore could not be verified; inspect before retrying."
            )
        return ResourceApplyReceipt(remote_id=remote_id)
