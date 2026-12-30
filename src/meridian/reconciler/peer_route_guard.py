"""Pure fail-closed guards for a future peer-route reconciliation driver.

These helpers do not execute commands or acquire ownership. The driver must
re-observe immediately before mutation, serialize writers on the source host,
persist proof after successful creation, and arm independent rollback before
adding a route. A diagnostic review alone is neither ownership nor permission.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import Any

from meridian.diagnostics.peer_route_review import PeerRouteReview, RouteReviewRefused, review_peer_route


class PeerRouteState(str, Enum):
    ABSENT = "absent"
    OWNED = "owned"
    CONFLICT = "conflict"


@dataclass(frozen=True)
class GuardedPeerRoute:
    """Reviewed parameters and exact argument vectors, without performing I/O."""

    review: PeerRouteReview

    def _route_argv(self, verb: str) -> tuple[str, ...]:
        route = self.review
        return (
            "ip", "-4", "route", verb, f"{route.peer}/32",
            "table", "main", "via", route.gateway, "dev", route.device,
            "src", route.source, "proto", "static", "metric", str(route.metric),
            "mtu", str(route.mtu), "advmss", str(route.advmss),
        )

    def add_argv(self, fresh_snapshot: str, *, approved_fingerprint: str) -> tuple[str, ...]:
        """Only permit a fresh, unchanged review with no existing exact route."""
        route = self.review
        fresh = review_peer_route(fresh_snapshot, route.peer, route.mtu)
        if fresh != route or approved_fingerprint != fresh.fingerprint:
            raise RouteReviewRefused("The peer route review changed or was not approved; review again.")
        return self._route_argv("add")

    def state(self, exact_json: str, *, owner_fingerprint: str | None) -> PeerRouteState:
        """Classify successful all-table inspection; malformed evidence raises."""
        rows = json.loads(exact_json)
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError("Invalid peer-route evidence.")
        if not rows:
            return PeerRouteState.ABSENT
        if (
            len(rows) != 1
            or owner_fingerprint != self.review.fingerprint
            or not self._matches(rows[0])
        ):
            return PeerRouteState.CONFLICT
        return PeerRouteState.OWNED

    def _matches(self, row: dict[str, Any]) -> bool:
        """Recognize only the intended plain main-table static /32 route."""
        route = self.review
        if set(row) - {
            "dst", "gateway", "dev", "prefsrc", "protocol", "metric",
            "metrics", "flags", "scope", "table", "type",
        }:
            return False
        metrics = row.get("metrics")
        # iproute2 emits an array containing one object; accept the single-object
        # representation as well, but not multiple metric groups or extra fields.
        if isinstance(metrics, list) and len(metrics) == 1:
            metrics = metrics[0]
        return (
            row.get("dst") in (route.peer, f"{route.peer}/32")
            and row.get("gateway") == route.gateway
            and row.get("dev") == route.device
            and row.get("prefsrc") == route.source
            and row.get("protocol") in ("static", 4)
            and row.get("metric") == route.metric
            and row.get("table", "main") in ("main", 254)
            and row.get("type", "unicast") == "unicast"
            and row.get("scope", "global") == "global"
            and row.get("flags", []) == []
            and metrics == {"mtu": route.mtu, "advmss": route.advmss}
        )

    def rollback_argv(self, exact_json: str, *, owner_fingerprint: str | None) -> tuple[str, ...] | None:
        """Delete only the exact owned route; absence requires no mutation."""
        state = self.state(exact_json, owner_fingerprint=owner_fingerprint)
        if state is PeerRouteState.ABSENT:
            return None
        if state is not PeerRouteState.OWNED:
            raise RouteReviewRefused("Existing peer route is foreign or changed; refusing deletion.")
        return self._route_argv("del")


def guarded_peer_route(snapshot: str, peer: str, mtu: int) -> GuardedPeerRoute:
    """Build the guard from complete read-only review evidence."""
    return GuardedPeerRoute(review_peer_route(snapshot, peer, mtu))

