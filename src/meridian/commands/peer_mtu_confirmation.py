"""Interactive-only admission and bounded confirmation for peer route changes."""

from __future__ import annotations

import os
import select
import sys
from collections.abc import Mapping
from typing import TYPE_CHECKING

from meridian.reconciler.resources import ResourceReconcileError

if TYPE_CHECKING:
    from meridian.cluster import ClusterConfig
    from meridian.core.topology import SetupIntent
    from meridian.reconciler.peer_route_control import Confirm


def confirmation_for(
    cluster: ClusterConfig, intent: SetupIntent, *, yes: bool, machine_output: bool,
    forget_unreachable: bool = False,
) -> Confirm | None:
    """Only reviewed CLI calls may admit peer MTU, including removal of a saved route."""
    bindings = cluster.managed_bindings
    # Older in-memory fleet fixtures may carry the legacy list representation.
    records = bindings.values() if isinstance(bindings, Mapping) else bindings
    if not intent.peer_mtu and not any(
        binding.resource_kind == "peer_mtu"
        and (binding.active or binding.generation > cluster.active_generation)
        for binding in records
    ):
        return None
    if (
        yes or machine_output or forget_unreachable or os.name != "posix"
        or not sys.stdin.isatty() or not sys.stdout.isatty()
    ):
        raise ResourceReconcileError(
            "Peer MTU is preview-only outside an interactive terminal.",
            hint="Review and run fleet import or apply without --yes, JSON, piping or --forget-unreachable "
                 "in a Linux/WSL interactive terminal. Each route requires explicit confirmation.",
        )
    return confirm_route


def confirm_route(word: str, seconds: float) -> bool:
    """Never let EOF, timeout, interruption or a different word authorize a mutation."""
    if word not in ("COMMIT", "RETIRE") or seconds <= 0 or not sys.stdin.isatty():
        return False
    if word == "COMMIT":
        print("Test sites through the VPN now. This does not prove throughput improvement.", file=sys.stderr)
    else:
        print("Retire the displayed managed route and disable its boot restore.", file=sys.stderr)
    print(f"Type {word} within {int(seconds)} seconds to confirm: ", end="", flush=True, file=sys.stderr)
    try:
        ready, _, _ = select.select([sys.stdin], [], [], seconds)
        return bool(ready and sys.stdin.readline().strip() == word)
    except (OSError, ValueError, KeyboardInterrupt):
        return False
