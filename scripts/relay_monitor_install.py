"""Explicit first installation of a DEV relay monitor; never deploys Realm or Xray."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict

from meridian import config
from meridian.cluster import ClusterConfig
from meridian.control.client import ControlClient
from meridian.core.errors import MeridianError
from meridian.fleet_contexts import refuse_if_superseded
from meridian.reconciler.relay_monitor_install import install_relay_monitor
from meridian.reconciler.relay_monitor_preflight import preview_relay_monitor
from meridian.resolve import connection_for_entry
from meridian.servers import ServerRegistry


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", help="Saved remote standalone relay name, address or ID")
    parser.add_argument("--install", action="store_true", help="Install only after interactive confirmation")
    args = parser.parse_args()
    try:
        refuse_if_superseded()
        cluster = ClusterConfig.load()
        entry = ServerRegistry(config.SERVER_PROFILES_FILE).find(args.server)
        if entry is None or entry.runs_here():
            parser.error("Choose a saved remote relay server.")
        with ControlClient(cluster.panel.url, cluster.panel.api_token) as client:
            with connection_for_entry(entry) as conn:
                preview = preview_relay_monitor(cluster, client, conn, entry.id)
                print(json.dumps(asdict(preview), indent=2))
                if not args.install:
                    return 0
                confirmation = f"INSTALL {entry.id}"
                if input(f"DEV relay only. Type {confirmation} to enroll and start its monitor: ") != confirmation:
                    print("Cancelled; nothing installed.")
                    return 1
                result = install_relay_monitor(cluster, client, conn, preview)
        print(json.dumps(asdict(result), indent=2))
        return 0
    except (EOFError, KeyboardInterrupt):
        print("Interrupted. Inspect monitor registration and service state before retrying.")
        return 1
    except MeridianError as exc:
        print(f"Relay monitor: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
