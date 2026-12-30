"""Run a reviewed, automatically expiring MTU trial on one DEV server.

Requires root SSH, systemd and Python 3.10+ on the source. No permanent changes.
Obtain the review fingerprint with meridian check SOURCE --mtu-to PEER
--mtu-preview MTU. Only an explicit matching fingerprint allows a trial.
"""

from __future__ import annotations

import argparse
import io
import re
import shlex
import subprocess
import zipfile
from pathlib import Path

from meridian.diagnostics.mtu_probe import peer_ipv4
from meridian.diagnostics.peer_route_review import MAX_MTU, MIN_MTU
from meridian.reconciler.peer_route_trial import MAX_SECONDS, MIN_SECONDS

MODULES = (
    "meridian/diagnostics/mtu_probe.py",
    "meridian/diagnostics/peer_route_review.py",
    "meridian/reconciler/peer_route_guard.py",
    "meridian/reconciler/peer_route_trial.py",
)

# SSH only transfers the reviewed worker and starts an independent systemd job.
# The job itself writes the route and arms its rollback, not the SSH process.
BOOTSTRAP = r"""
import os, pathlib, subprocess, sys, tempfile
if os.geteuid() != 0:
    raise SystemExit("Root SSH required.")
if sys.version_info < (3, 10):
    raise SystemExit("Python 3.10+ required.")
os.umask(0o077)
directory = pathlib.Path(tempfile.mkdtemp(prefix="netmtu-", dir="/run"))
bundle = directory / "trial.zip"
payload = sys.stdin.buffer.read(262145)
if len(payload) > 262144:
    raise SystemExit("Trial worker too large.")
bundle.write_bytes(payload)
unit = directory.name + "-apply"
print("Trial directory:", directory, flush=True)
print("Apply unit:", unit + ".service", flush=True)
print("Rollback result:", directory / "rollback.result", flush=True)
result = subprocess.run([
    "systemd-run", "--wait", "--unit=" + unit, "--property=Type=oneshot",
    "--property=TimeoutStartSec=100s", "/usr/bin/python3", str(bundle),
    "apply", str(directory), *sys.argv[1:]
], timeout=110)
report = directory / "apply.result"
if report.is_file():
    print(report.read_text(), end="")
else:
    print("No apply result; inspect the systemd journal before retrying.")
raise SystemExit(result.returncode)
"""


def bundle(source: Path) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        # Zip imports require the packages to be explicit (not namespace-only).
        for package in ("meridian", "meridian/diagnostics", "meridian/reconciler"):
            archive.writestr(package + "/__init__.py", "")
        for path in MODULES:
            archive.write(source / path, path)
        archive.writestr("__main__.py", "from meridian.reconciler.peer_route_trial import main\nraise SystemExit(main())\n")
    return buffer.getvalue()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="root@IPv4 source host")
    parser.add_argument("peer", type=peer_ipv4)
    parser.add_argument("--mtu", type=int, required=True)
    parser.add_argument("--review", required=True, help="Exact fingerprint from the read-only preview")
    parser.add_argument("--seconds", type=int, default=180)
    args = parser.parse_args()
    try:
        if not args.source.startswith("root@"):
            raise ValueError("Source must be root@IPv4.")
        source = "root@" + peer_ipv4(args.source.removeprefix("root@"))
        if source.removeprefix("root@") == args.peer:
            raise ValueError("Source and peer must differ.")
        if not re.fullmatch(r"[0-9a-f]{64}", args.review):
            raise ValueError("Review fingerprint must contain 64 lowercase hexadecimal characters.")
        if not MIN_MTU <= args.mtu <= MAX_MTU:
            raise ValueError("MTU must be 1280–1500 bytes.")
        if not MIN_SECONDS <= args.seconds <= MAX_SECONDS:
            raise ValueError("Trial duration must be 60–600 seconds.")
    except ValueError as exc:
        parser.error(str(exc))
    root = Path(__file__).resolve().parents[1] / "src"
    command = shlex.join(("python3", "-c", BOOTSTRAP, args.peer, str(args.mtu), args.review, str(args.seconds)))
    try:
        result = subprocess.run(
            ("ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", source, command),
            input=bundle(root), timeout=130, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        print("SSH result unavailable. A started systemd trial may still run; inspect its timer and route before retrying.")
        return 1
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())

