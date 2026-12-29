"""Collect per-peer IPv4 MTU evidence without modifying host configuration."""

from __future__ import annotations

import re
import shlex
import time

from meridian.core.execution import ServerConnection
from meridian.core.verification import VerificationCheck, VerificationStatus
from meridian.diagnostics.evidence import finding, finish_check
from meridian.diagnostics.mtu_probe import REMOTE_SCRIPT, SSH_TIMEOUT, parse_probes, peer_ipv4, verdict
from meridian.ssh import SSHError


def check_path_mtu(conn: ServerConnection, peer: str) -> VerificationCheck:
    started = time.monotonic()
    peer = peer_ipv4(peer)
    command = f"sh -c {shlex.quote(REMOTE_SCRIPT)} sh {shlex.quote(peer)}"
    try:
        result = conn.run(command, timeout=SSH_TIMEOUT, sudo=False)
        if result.returncode != 0:
            raise ValueError("SSH or remote probe did not complete")
        probes = parse_probes(result.stdout)
    except (OSError, SSHError, ValueError):
        evidence = finding(
            "PATH_MTU",
            "skipped",
            f"{peer}: SSH or IPv4 probe evidence unavailable",
            "Check SSH and the source server's iproute2 and ping tools, then retry.",
        )
    else:
        outcome = verdict(probes)
        status: VerificationStatus = (
            "passed" if outcome.startswith("PASS:") else "skipped" if outcome.startswith("INCONCLUSIVE:") else "warning"
        )
        sizes = ", ".join(
            f"{probe.size}: {probe.received}/{probe.sent}" + (" (too large)" if probe.too_big else "")
            for probe in probes
        )
        tcp = _tcp_summary(result.stdout)
        route = _route_summary(result.stdout)
        evidence = finding(
            "PATH_MTU", status,
            f"{peer}: {outcome} IPv4 bytes (replies/sent): {sizes}. {route} {tcp}",
            "" if status == "passed" else "Repeat in both directions; compare TCP under load before changing MTU.",
        )
    return finish_check("path_mtu", "IPv4 path MTU", [evidence], started)


def _tcp_summary(output: str) -> str:
    # Only validated numeric tokens from ss; counters are cumulative, not a loss rate.
    section = output.partition("@@ tcp-before\n")[2].partition("@@ mtu-probing\n")[0]
    rows = [
        " ".join(re.findall(r"\b(?:mss|advmss|pmtu):\d+\b|\bretrans:\d+/\d+\b", line))
        for line in section.splitlines()
    ]
    rows = [row for row in rows if row]
    if not rows:
        return "No TCP metrics available at the snapshot."
    return f"TCP snapshot ({len(rows)} sockets, cumulative retrans): " + "; ".join(rows[:8])


def _route_summary(output: str) -> str:
    before = output.partition("@@ route\n")[2].partition("@@ host-route\n")[0]
    after = output.partition("@@ route-after\n")[2].partition("@@ done")[0]
    host = output.partition("@@ host-route\n")[2].partition("@@ interface\n")[0]
    interface = output.partition("@@ interface\n")[2].partition("@@ tcp-before\n")[0]

    def mtu(section: str) -> str:
        values = re.findall(r"\b(?:mtu|advmss) \d+\b", section)
        return ", ".join(values) if values else "not reported"

    return (
        f"Route before: {mtu(before)}; after: {mtu(after)}; "
        f"host route: {mtu(host)}; interface: {mtu(interface)}."
    )
