"""Preview or enable TCP checks for a single DEV Relay to Gateway hop."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, replace

from meridian import config
from meridian.cluster import ClusterConfig
from meridian.control.client import ControlClient
from meridian.core.errors import MeridianError
from meridian.fleet_contexts import refuse_if_superseded
from meridian.reconciler.relay_tcp import enable, preview
from meridian.resolve import connection_for_entry
from meridian.servers import ServerRegistry


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", help="Saved relay name, address or ID")
    parser.add_argument("--enable", action="store_true", help="Enable only after interactive confirmation")
    args = parser.parse_args()
    try:
        refuse_if_superseded()
        cluster = ClusterConfig.load()
        registry = ServerRegistry(config.SERVER_PROFILES_FILE)
        entry = registry.find(args.server)
        if entry is None or entry.runs_here():
            parser.error("Choose a saved remote relay server.")
        with ControlClient(cluster.panel.url, cluster.panel.api_token) as client:
            with connection_for_entry(entry) as conn:
                report = preview(cluster, client, conn, registry, entry.id)
                print(json.dumps(asdict(replace(report, credential="[redacted]")), indent=2))
                if not args.enable:
                    return 0
                confirmation = f"ENABLE {entry.id}"
                if input(f"DEV relay only. Type {confirmation} to enable TCP probes and restart Netmon: ") != confirmation:
                    print("Cancelled; nothing enabled.")
                    return 1
                checks = enable(cluster, client, conn, registry, report)
        print(json.dumps(checks, indent=2))
        return 0
    except (EOFError, KeyboardInterrupt):
        print("Interrupted. Inspect monitor artifacts and status before retrying.")
        return 1
    except MeridianError as exc:
        print(f"Relay TCP: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
