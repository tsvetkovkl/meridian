"""Read-only IPv4 path MTU evidence between two operator-owned servers (development tool).

Requires OpenSSH locally and Linux iproute2/iputils on the source. Does not
install packages, change network settings, or send traffic to third parties.
"""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import sys

from meridian.diagnostics.mtu_probe import (
    PACKET_SIZES as PACKET_SIZES,
    REMOTE_SCRIPT,
    SSH_TIMEOUT,
    parse_probes,
    peer_ipv4,
    verdict,
)

_SOURCE = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*")


def _source(value: str) -> str:
    if _SOURCE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("Use an SSH hostname or user@IPv4-address.")
    return value


def _destination(value: str) -> str:
    try:
        return peer_ipv4(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use a unicast IPv4 address of your destination server.") from exc


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Invalid SSH port.") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("SSH port must be between 1 and 65535.")
    return port


def _clean(value: str) -> str:
    return "".join(c for c in value if c.isprintable() or c in "\n\t")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=_source, help="SSH login of the source server")
    parser.add_argument("destination", type=_destination, help="IPv4 address of the destination server")
    parser.add_argument("--ssh-port", type=_port, default=22)
    args = parser.parse_args(argv)
    print(f"IPv4 path: {args.source} -> {args.destination}", flush=True)
    try:
        result = subprocess.run(
            [
                "ssh",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=8",
                "-o",
                "StrictHostKeyChecking=yes",
                "-p",
                str(args.ssh_port),
                args.source,
                f"sh -s -- {shlex.quote(args.destination)}",
            ],
            input=REMOTE_SCRIPT,
            capture_output=True,
            text=True,
            timeout=SSH_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        print("INCONCLUSIVE: SSH command unavailable or timed out.", file=sys.stderr)
        return 2
    # Only printable text and newlines are shown; remote output is untrusted.
    print(_clean(result.stdout), end="")
    if result.returncode != 0:
        print(f"INCONCLUSIVE: SSH or remote command failed ({result.returncode}).", file=sys.stderr)
        print(_clean(result.stderr), file=sys.stderr, end="")
        return 2
    try:
        probes = parse_probes(result.stdout)
    except ValueError as exc:
        print(f"INCONCLUSIVE: {exc}", file=sys.stderr)
        return 2
    print("\nSummary (total IPv4 bytes; replies/transmitted):")
    for probe in probes:
        note = " / packet too large reported" if probe.too_big else ""
        print(f"{probe.size:4} bytes: {probe.received}/{probe.sent}{note}")
    print(verdict(probes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
