"""Read-only review of a candidate peer-specific IPv4 MTU/MSS route.

The review is deliberately conservative: ordinary main-table routing only, a
single gateway, no existing exact host route, and no writes. A later resource
driver must re-observe the reviewed preconditions before any mutation.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from meridian.diagnostics.mtu_probe import peer_ipv4

if TYPE_CHECKING:
    from meridian.core.execution import ServerConnection
    from meridian.core.verification import VerificationCheck

MIN_MTU = 1280
MAX_MTU = 1500
_ROUTE_METRIC = 42760

# No commands in this script write a route, sysctl, interface, or file.
_SNAPSHOT_SCRIPT = r"""
set -eu
export LC_ALL=C
peer=$1
printf '@@ lookup\n'
ip -j -4 route get "$peer"
printf '@@ exact\n'
ip -j -4 route show table all exact "$peer/32"
printf '@@ matching\n'
ip -j -4 route show table main match "$peer/32"
printf '@@ rules\n'
ip -j -4 rule show
printf '@@ links\n'
ip -j link show
printf '@@ done\n'
"""
_SECTIONS = ("lookup", "exact", "matching", "rules", "links")
_STANDARD_RULES = {(0, "local"), (32766, "main"), (32767, "default")}
_TABLE_NAMES = {255: "local", 254: "main", 253: "default"}


class RouteReviewRefused(ValueError):
    """Completed inspection found an unsupported or conflicting route."""


@dataclass(frozen=True)
class PeerRouteReview:
    peer: str
    source: str
    gateway: str
    device: str
    interface_mtu: int
    default_metric: int
    mtu: int
    advmss: int
    metric: int = _ROUTE_METRIC

    @property
    def fingerprint(self) -> str:
        # No volatile route-cache values or socket counters in the review.
        fields = (
            self.peer, self.source, self.gateway, self.device, self.interface_mtu,
            self.default_metric, self.mtu, self.advmss, self.metric,
        )
        return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()


def parse_review_mtu(value: str) -> int:
    if not re.fullmatch(r"[0-9]{4}", value) or not MIN_MTU <= int(value) <= MAX_MTU:
        raise ValueError(f"MTU must be an integer between {MIN_MTU} and {MAX_MTU} bytes.")
    return int(value)


def _sections(output: str) -> dict[str, list[dict[str, Any]]]:
    parts = re.split(r"^@@ ([a-z]+)\n", output.strip() + "\n", flags=re.MULTILINE)
    if parts[0] or tuple(parts[1::2]) != (*_SECTIONS, "done") or parts[-1].strip():
        raise ValueError("Incomplete route snapshot.")
    snapshot = {}
    for label, body in zip(parts[1:-2:2], parts[2:-2:2], strict=True):
        rows = json.loads(body)
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError("Unexpected route snapshot shape.")
        snapshot[label] = rows
    return snapshot


def _table(value: Any) -> Any:
    return _TABLE_NAMES.get(value, value) if isinstance(value, int) else value


def _plain_rules(rules: list[dict[str, Any]]) -> bool:
    if len(rules) != 3:
        return False
    actual = set()
    for rule in rules:
        if set(rule) - {"priority", "src", "dst", "table", "protocol", "flags"}:
            return False
        if rule.get("src") != "all" or rule.get("dst", "all") != "all" or rule.get("flags", []):
            return False
        priority, table = rule.get("priority"), _table(rule.get("table"))
        if type(priority) is not int or not isinstance(table, str):
            return False
        actual.add((priority, table))
    return actual == _STANDARD_RULES


def review_peer_route(output: str, peer: str, mtu: int) -> PeerRouteReview:
    """Refuse ambiguous routing rather than guessing how to change a host."""
    peer = peer_ipv4(peer)
    if type(mtu) is not int or not MIN_MTU <= mtu <= MAX_MTU:
        raise ValueError("MTU outside the supported review range.")
    snapshot = _sections(output)
    if snapshot["exact"]:
        raise RouteReviewRefused("An exact peer route already exists; it must not be overwritten.")
    if not _plain_rules(snapshot["rules"]):
        raise RouteReviewRefused("Nonstandard IPv4 policy routing; manual inspection required.")
    lookups, matching = snapshot["lookup"], snapshot["matching"]
    if len(lookups) != 1 or len(matching) != 1 or matching[0].get("dst") != "default":
        raise RouteReviewRefused("Expected a single effective default route and no more-specific route.")
    lookup, default = lookups[0], matching[0]
    for row in (lookup, default):
        if (
            row.get("type", "unicast") != "unicast"
            or _table(row.get("table", "main")) != "main"
            or any(key in row for key in ("nexthops", "nhid", "encap", "multipath"))
        ):
            raise RouteReviewRefused("Unsupported route type, table or next-hop configuration.")
        if row.get("flags", []):
            raise RouteReviewRefused("Route has nonstandard flags; manual inspection required.")
    device = lookup.get("dev")
    if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", device):
        raise RouteReviewRefused("Cannot identify a supported network interface.")
    if lookup.get("dst") != peer or default.get("dev") != device:
        raise RouteReviewRefused("Lookup disagrees with the reviewed peer or default interface.")
    try:
        gateway = peer_ipv4(lookup["gateway"])
        source = peer_ipv4(lookup.get("prefsrc") or lookup["src"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RouteReviewRefused("No unambiguous IPv4 gateway and source address found.") from exc
    if gateway != default.get("gateway") or peer in (source, gateway):
        raise RouteReviewRefused("Lookup disagrees with the default gateway or peer is local.")
    if any(key in default for key in ("metrics", "mtu", "advmss", "pref", "tos")):
        raise RouteReviewRefused("Default route has explicit transport parameters; manual inspection required.")
    default_metric = default.get("metric", 0)
    if type(default_metric) is not int or not 0 <= default_metric <= 2**32 - 1:
        raise RouteReviewRefused("Unsupported default route metric.")
    links = [link for link in snapshot["links"] if link.get("ifname") == device]
    if len(links) != 1:
        raise ValueError("Interface evidence unavailable.")
    link = links[0]
    if link.get("master") or link.get("link_netnsid") is not None:
        raise RouteReviewRefused("Interface belongs to another network context.")
    interface_mtu = link.get("mtu")
    if type(interface_mtu) is not int or interface_mtu <= 0:
        raise ValueError("Interface MTU evidence unavailable.")
    flags = link.get("flags", [])
    if not isinstance(flags, list) or "UP" not in flags or "LOOPBACK" in flags:
        raise RouteReviewRefused("Interface is not an active non-loopback interface.")
    if mtu > interface_mtu:
        raise RouteReviewRefused("Requested MTU exceeds the source interface MTU.")
    cached_mtu = lookup.get("mtu")
    if type(cached_mtu) is int and cached_mtu > 0 and mtu > cached_mtu:
        raise RouteReviewRefused("Requested MTU exceeds the reported route MTU.")
    return PeerRouteReview(peer, source, gateway, device, interface_mtu, default_metric, mtu, mtu - 40)


def route_snapshot_command(peer: str) -> str:
    """The same bounded, read-only snapshot used for preview and guarded trials."""
    return f"sh -c {shlex.quote(_SNAPSHOT_SCRIPT)} sh {shlex.quote(peer_ipv4(peer))}"


def check_peer_route_review(conn: ServerConnection, peer: str, mtu: int) -> VerificationCheck:
    """Observe and describe a candidate route; never apply it."""
    from meridian.diagnostics.evidence import finding, finish_check
    from meridian.ssh import SSHError

    started = time.monotonic()
    peer = peer_ipv4(peer)
    command = route_snapshot_command(peer)
    try:
        result = conn.run(command, timeout=20, sudo=False)
        if result.returncode:
            raise ValueError("Remote route inspection did not complete.")
        review = review_peer_route(result.stdout, peer, mtu)
    except RouteReviewRefused as exc:
        evidence = finding(
            "PEER_ROUTE_REVIEW", "warning", f"{peer}: preview refused: {exc}",
            "Do not replace an existing route or bypass routing-policy checks.",
        )
    except (OSError, SSHError, ValueError, TypeError):
        evidence = finding(
            "PEER_ROUTE_REVIEW", "skipped", f"{peer}: complete IPv4 route evidence unavailable.",
            "Check SSH and iproute2 on the source server, then retry.",
        )
    else:
        evidence = finding(
            "PEER_ROUTE_REVIEW",
            "passed",
            f"Preview only: {review.peer}/32 via {review.gateway} dev {review.device} "
            f"src {review.source} metric {review.metric} mtu {review.mtu} advmss {review.advmss}. "
            f"Interface MTU: {review.interface_mtu}. No existing exact route or custom IPv4 rules. "
            f"Review {review.fingerprint}. No settings changed; TCP performance not verified.",
        )
    return finish_check("peer_route_review", "IPv4 peer route preview", [evidence], started)

