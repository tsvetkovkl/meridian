"""Host-only monitor identities on reviewed relay servers.

A monitor reuses the authenticated agent report transport, never an Xray spec.
The persistent marker is separate from billing and node workload accounting.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from meridian.control.errors import ServiceError
from meridian.control.store import Store

_PREFIX = "hostmon-"
_ID = re.compile(r"hostmon-[0-9a-f]{24}")
_META = "host_monitor:"


def monitor_node_id(server_ref: str) -> str:
    """Stable identity scoped to one physical server within a fleet."""
    return _PREFIX + hashlib.sha256(server_ref.encode()).hexdigest()[:24]


def relay_monitor_candidates(intent: dict[str, Any]) -> dict[str, str]:
    """Only standalone relay hosts in the applied intent, never a workload or control host."""
    excluded: set[str] = set()
    workload_ids: set[str] = set()
    control = intent.get("control") or {}
    if isinstance(control, dict) and isinstance(control.get("server_ref"), str):
        excluded.add(control["server_ref"])
    for kind in ("exits", "routing_gateways"):
        for item in intent.get(kind) or []:
            if isinstance(item, dict):
                if isinstance(item.get("server_ref"), str):
                    excluded.add(item["server_ref"])
                if isinstance(item.get("id"), str):
                    workload_ids.add(item["id"])
    candidates: dict[str, str] = {}
    for relay in intent.get("transparent_relays") or []:
        if not isinstance(relay, dict):
            continue
        for ref in relay.get("hop_server_refs") or []:
            if not isinstance(ref, str) or not ref or ref in excluded:
                continue
            node_id = monitor_node_id(ref)
            if node_id not in workload_ids:
                candidates[node_id] = ref
    return candidates


class HostMonitors:
    """Persist role admission before issuing a node enrollment grant."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def server_ref(self, node_id: str) -> str | None:
        return self.store.meta(_META + node_id)

    def prepare_enrollment(self, node_id: str, intent: dict[str, Any]) -> None:
        if not _ID.fullmatch(node_id):
            return
        ref = relay_monitor_candidates(intent).get(node_id)
        marker = self.server_ref(node_id)
        existing = self.store.row("SELECT node_id FROM nodes WHERE node_id = ?", (node_id,))
        if ref is None:
            # Existing workload IDs using the namespace predate monitor admission.
            if existing is not None and marker is None:
                return
            raise ServiceError("invalid_request", "Monitor requires an applied standalone relay.", 400)
        if (existing is not None and marker is None) or (marker is not None and marker != ref):
            raise ServiceError("invalid_request", "Monitor identity conflicts with an existing node.", 400)
        self.store.set_meta(_META + node_id, ref)

    def refuse_workload(self, node_id: str) -> None:
        if self.server_ref(node_id) is not None:
            raise ServiceError("invalid_request", "Host monitor accepts telemetry only.", 400)
