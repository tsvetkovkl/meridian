"""Explicit DEV peer-route commit, boot activation and retirement via root SSH."""

from __future__ import annotations

import argparse
import os
import select
import shlex
import subprocess
import sys

from meridian.diagnostics.mtu_probe import peer_ipv4
from meridian.diagnostics.peer_route_status import managed_route_owner
from meridian.reconciler.peer_route_control import PeerRouteControl


def confirmation(word: str, seconds: float) -> bool:
    if word == "COMMIT":
        print("Test sites through the VPN now. This does not prove throughput improvement.")
    elif word == "RETIRE":
        print("Retire the managed route and disable its boot restore.")
    else:
        print("Enable boot restore for the matching committed route.")
    print(f"Type {word} within {int(seconds)} seconds to confirm: ", end="", flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], seconds)
    return bool(ready and sys.stdin.readline().strip() == word)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="Saved IPv4 source in selected DEV fleet")
    parser.add_argument("peer", help="Saved IPv4 destination in selected DEV fleet")
    commands = parser.add_subparsers(dest="action", required=True)
    apply = commands.add_parser("apply", help="Stage, test, explicitly commit and enable boot restore")
    apply.add_argument("--mtu", type=int, required=True)
    apply.add_argument("--review", required=True)
    activate = commands.add_parser("activate", help="Resume boot activation of an already committed route")
    activate.add_argument("--review", required=True)
    commands.add_parser("retire", help="Explicitly disable boot restore and retire the route")
    args = parser.parse_args()
    if not os.environ.get("MERIDIAN_HOME"):
        parser.error("Explicitly select the DEV fleet with MERIDIAN_HOME.")
    if not sys.stdin.isatty():
        parser.error("An interactive terminal is required.")
    from meridian.cluster import ClusterConfig
    from meridian.commands.health import fleet_server_refs
    from meridian.config import SERVER_PROFILES_FILE
    from meridian.servers import ServerRegistry

    try:
        source, peer = peer_ipv4(args.source), peer_ipv4(args.peer)
        cluster = ClusterConfig.load()
        registry = ServerRegistry(SERVER_PROFILES_FILE)
        src, dst = registry.find(source), registry.find(peer)
        intent = cluster.topology_intent
        refs = fleet_server_refs(intent) if intent is not None else []
        if (
            src is None or dst is None or src.id not in refs or dst.id not in refs
            or src.host != source or dst.host != peer or source == peer
        ):
            raise ValueError("Both distinct IPv4 servers must belong to the selected fleet.")
        if src.user != "root":
            raise ValueError("DEV tool requires root SSH on the saved source.")
        owner = managed_route_owner(cluster.fleet_id or "", src.id, dst.id)

        def run(argv: tuple[str, ...], timeout: int) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ("ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                 "-o", "StrictHostKeyChecking=yes", "-p", str(src.port),
                 *(("-i", src.key_path) if src.key_path else ()), "--",
                 "root@" + source, shlex.join(argv)),
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=timeout, check=False,
            )

        control = PeerRouteControl(run, source, peer, owner)
        print(f"Selected fleet: {os.environ['MERIDIAN_HOME']}; {source} -> {peer}", flush=True)
        if args.action == "apply":
            return 0 if control.apply(args.mtu, args.review, confirmation) else 1
        if args.action == "activate":
            if not confirmation("ACTIVATE", 90):
                return 1
            control.resume_activation(args.review)
            return 0
        return 0 if control.retire(confirmation) else 1
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        print(f"Stopped: {exc}. Inspect --mtu-status and the printed worker unit before retrying.", file=sys.stderr)
        print("A pending stage expires independently; a committed route may remain.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
