"""Read-only IPv4 path MTU evidence between two operator-owned servers (development tool).

Requires OpenSSH locally and Linux iproute2/iputils on the source. Does not
install packages, change network settings, or send traffic to third parties.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass

# Total IPv4 packet sizes, including the normal 20-byte IP and 8-byte ICMP headers.
PACKET_SIZES = (84, 1280, 1360, 1400, 1450, 1492, 1500, 84)
PROBE_COUNT = 3
SSH_TIMEOUT = 65

_REMOTE = r"""
export LC_ALL=C
dest=$1
if ! command -v ip >/dev/null 2>&1 || ! command -v ping >/dev/null 2>&1; then
    echo 'ip or ping is unavailable' >&2
    exit 127
fi
printf '@@ route\n'
ip -4 route get "$dest" || exit 2
printf '@@ host-route\n'
ip -4 route show exact "$dest/32"
printf '@@ interface\n'
dev=$(ip -4 route get "$dest" | awk '{for(i=1;i<NF;i++) if($i=="dev") {print $(i+1); exit}}')
if [ -n "$dev" ]; then
    ip -o link show dev "$dev"
fi
printf '@@ tcp-before\n'
if command -v ss >/dev/null 2>&1; then
    ss -4tin dst "$dest" | awk '
        {for(i=1;i<=NF;i++) if($i ~ /^(mss|advmss|pmtu|retrans):/) printf "%s ", $i}
        /mss:|advmss:|pmtu:|retrans:/ {printf "\n"}'
else
    echo 'ss is unavailable'
fi
printf '@@ mtu-probing\n'
if command -v sysctl >/dev/null 2>&1; then
    sysctl net.ipv4.tcp_mtu_probing net.ipv4.tcp_base_mss
fi
for size in 84 1280 1360 1400 1450 1492 1500 84; do
    printf '@@ probe %s\n' "$size"
    # iputils -w changes -c to a reply target, sending extra probes on loss.
    ping -4 -n -M do -c 3 -i 0.25 -W 1 -s "$((size - 28))" "$dest" 2>&1
    printf '@@ status %s\n' "$?"
done
printf '@@ route-after\n'
ip -4 route get "$dest"
printf '@@ done\n'
"""

_SUMMARY = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received")
_MARKER = re.compile(r"^@@ probe (\d+)\n(.*?)^@@ status (\d+)$", re.MULTILINE | re.DOTALL)
_TOO_BIG = re.compile(r"message too long|frag needed|fragmentation needed|packet too big", re.IGNORECASE)
_SOURCE = re.compile(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*@)?[A-Za-z0-9][A-Za-z0-9_.-]*")


@dataclass(frozen=True)
class Probe:
    size: int
    sent: int | None
    received: int | None
    too_big: bool
    exit_code: int

    @property
    def full(self) -> bool:
        return self.exit_code == 0 and self.sent == PROBE_COUNT and self.received == PROBE_COUNT

    @property
    def complete(self) -> bool:
        return self.too_big or (self.exit_code in (0, 1) and self.sent == PROBE_COUNT)


def parse_probes(output: str) -> list[Probe]:
    if not output.rstrip().endswith("@@ done"):
        raise ValueError("The remote report was incomplete.")
    probes = []
    for match in _MARKER.finditer(output):
        size, body, status = match.groups()
        summary = _SUMMARY.search(body)
        probes.append(
            Probe(
                int(size),
                int(summary[1]) if summary else None,
                int(summary[2]) if summary else None,
                bool(_TOO_BIG.search(body)),
                int(status),
            )
        )
    if tuple(probe.size for probe in probes) != PACKET_SIZES:
        raise ValueError("The remote probe sequence was incomplete or unexpected.")
    return probes


def verdict(probes: list[Probe]) -> str:
    if not probes[0].full or not probes[-1].full:
        return "INCONCLUSIVE: small control packets did not consistently answer."
    sizes = probes[1:-1]
    if any(not probe.complete for probe in sizes):
        return "INCONCLUSIVE: at least one size could not finish its measurement."
    largest = max(probe.size for probe in probes if probe.full)
    if all(probe.full for probe in sizes):
        return "PASS: all tested sizes through 1500 bytes answered; TCP traffic was not load-tested."
    if any(not probe.full and probe.size < largest for probe in sizes):
        return f"MIXED: smaller packets were lost while {largest}-byte packets answered; not a clean size threshold."
    if any(probe.too_big for probe in sizes):
        return f"SIZE LIMIT REPORTED: largest consistently answered size {largest} bytes (not an exact PMTU)."
    return (
        f"POSSIBLE SIZE-DEPENDENT LOSS: largest consistently answered size {largest} bytes; "
        "repeat the test and inspect TCP before attributing a cause."
    )


def _source(value: str) -> str:
    if _SOURCE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("Use an SSH hostname or user@IPv4-address.")
    return value


def _destination(value: str) -> str:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise argparse.ArgumentTypeError("Use an IPv4 address of your destination server.") from exc
    if address.is_unspecified or address.is_multicast or address.is_loopback or str(address) == "255.255.255.255":
        raise argparse.ArgumentTypeError("Use a unicast peer address, not loopback or broadcast.")
    return str(address)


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
            input=_REMOTE,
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
