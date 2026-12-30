"""Preview or install the inactive DEV peer-route worker via root SSH.

Default is read-only preview. --install publishes only the two reviewed
artifacts; it never enables units, starts workers or changes routes.
"""

from __future__ import annotations

import argparse
import hashlib
import shlex
import subprocess
from pathlib import Path

from meridian.diagnostics.mtu_probe import peer_ipv4
from meridian.reconciler import peer_route_installer
from meridian.reconciler.peer_route_worker_bundle import worker_bundle
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="root@IPv4 DEV host")
    parser.add_argument("--install", action="store_true", help="Install inactive artifacts after preview")
    args = parser.parse_args()
    try:
        if not args.source.startswith("root@"):
            raise ValueError("Source must be root@IPv4.")
        source = "root@" + peer_ipv4(args.source.removeprefix("root@"))
    except ValueError as exc:
        parser.error(str(exc))

    bundle = worker_bundle()
    if peer_route_installer.__file__ is None:
        raise RuntimeError("Installer source unavailable.")
    program = Path(peer_route_installer.__file__).read_text(encoding="utf-8")
    command = shlex.join((
        "/usr/bin/python3", "-I", "-c", program,
        "install" if args.install else "preview",
        hashlib.sha256(bundle).hexdigest(), hashlib.sha256(RESTORE_UNIT.encode()).hexdigest(), RESTORE_UNIT,
    ))
    try:
        result = subprocess.run(
            ("ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
             "-o", "StrictHostKeyChecking=yes", "--", source, command),
            input=bundle, timeout=180, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        print("SSH result unavailable. Inspect artifact status before retrying; no route action was requested.")
        return 1
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
