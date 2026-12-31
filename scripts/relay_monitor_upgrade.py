"""Read-only DEV preflight for upgrading an installed relay host monitor."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict

from meridian import config
from meridian.cluster import ClusterConfig
from meridian.control.client import ControlClient
from meridian.core.errors import MeridianError
from meridian.fleet_contexts import refuse_if_superseded
from meridian.reconciler.relay_monitor_upgrade import preview_relay_monitor_upgrade
from meridian.resolve import connection_for_entry
from meridian.servers import ServerRegistry


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", help="Saved relay name, address or ID")
    args = parser.parse_args()
    try:
        refuse_if_superseded()
        cluster = ClusterConfig.load()
        entry = ServerRegistry(config.SERVER_PROFILES_FILE).find(args.server)
        if entry is None or entry.runs_here():
            parser.error("Choose a saved remote relay server.")
        with ControlClient(cluster.panel.url, cluster.panel.api_token) as client:
            with connection_for_entry(entry) as conn:
                report = preview_relay_monitor_upgrade(cluster, client, conn, entry.id)
        print(json.dumps(asdict(report), indent=2))
        return 0
    except MeridianError as exc:
        print(f"Upgrade preflight refused: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
