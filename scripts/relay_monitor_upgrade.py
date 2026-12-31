"""Preview or explicitly upgrade an installed DEV relay host monitor."""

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
from meridian.reconciler.relay_monitor_upgrade_apply import upgrade_relay_monitor
from meridian.resolve import connection_for_entry
from meridian.servers import ServerRegistry


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", help="Saved relay name, address or ID")
    parser.add_argument("--upgrade", action="store_true", help="Upgrade only after interactive confirmation")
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
                if not args.upgrade:
                    return 0
                confirmation = f"UPGRADE {entry.id}"
                if input(f"DEV relay only. Type {confirmation} to update its monitor: ") != confirmation:
                    print("Cancelled; nothing upgraded.")
                    return 1
                upgraded = upgrade_relay_monitor(cluster, client, conn, report)
        print(json.dumps(asdict(upgraded), indent=2))
        return 0
    except (EOFError, KeyboardInterrupt):
        print("Interrupted. Inspect monitor artifacts and status before retrying.")
        return 1
    except MeridianError as exc:
        print(f"Relay monitor upgrade: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
