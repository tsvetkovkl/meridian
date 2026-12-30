"""Read-only SSH observation of managed peer-route ownership and worker readiness."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from meridian.diagnostics.mtu_probe import peer_ipv4
from meridian.reconciler.peer_route_guard import PeerRouteState
from meridian.reconciler.peer_route_journal import PeerRouteJournal
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT
from meridian.reconciler.peer_route_worker_bundle import worker_bundle

if TYPE_CHECKING:
    from meridian.core.execution import ServerConnection
    from meridian.core.verification import VerificationCheck, VerificationStatus

# Do not run the remote worker to inspect it. No mkdir, touch, lock creation,
# service changes, probes or route changes; even absent directories stay absent.
# The same peer lock is opened read-only if present. If it appears during the
# observation, discard the entire snapshot rather than infer absence.
REMOTE_STATUS = r"""
import fcntl, hashlib, ipaddress, json, os, pathlib, stat, subprocess, sys
if os.geteuid() != 0:
    raise SystemExit("Root privileges required.")
peer = str(ipaddress.IPv4Address(sys.argv[1]))
def directory(path, private):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
        raise ValueError("Unsafe managed directory")
    if (stat.S_IMODE(info.st_mode) != 0o700 if private else info.st_mode & 0o022):
        raise ValueError("Unsafe managed directory permissions")
    return True
def read(path, limit, private):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
            raise ValueError("Unsafe managed file")
        if (stat.S_IMODE(info.st_mode) != 0o600 if private else info.st_mode & 0o022):
            raise ValueError("Unsafe managed file permissions")
        data = handle.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Managed file too large")
        return data
def digest(data):
    return hashlib.sha256(data).hexdigest() if data is not None else None
locks = pathlib.Path("/run/netmtu-locks")
state = pathlib.Path("/var/lib/netmtu")
installed = pathlib.Path("/usr/lib/netmtu")
lock_path = locks / peer
fd = None
try:
    if directory(locks, True):
        try:
            fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            pass
    if fd is not None:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("Unsafe managed lock")
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    record = read(state / (peer + ".json"), 8192, True) if directory(state, True) else None
    bundle = read(installed / "worker.zip", 262144, False) if directory(installed, False) else None
    unit = read(pathlib.Path("/etc/systemd/system/netmtu-restore@.service"), 16384, False)
    boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    routes = subprocess.run(
        ["ip", "-j", "-4", "route", "show", "table", "all", "exact", peer + "/32"],
        check=True, capture_output=True, text=True, timeout=10,
    ).stdout
    if len(routes) > 65536:
        raise ValueError("Route evidence too large")
    if fd is None:
        try:
            lock_path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError("Peer lock appeared during inspection")
    print(json.dumps({"boot": boot, "record": record.decode("utf-8") if record is not None else None,
                      "routes": json.loads(routes), "bundle": digest(bundle), "unit": digest(unit)}))
finally:
    if fd is not None:
        os.close(fd)
"""


@dataclass(frozen=True)
class ManagedRouteStatus:
    state: str
    detail: str
    worker: str


def managed_route_owner(fleet_id: str, source_ref: str, peer_ref: str) -> str:
    """Stable per-fleet directional identity, independent of plan generation."""
    if not fleet_id or not source_ref or not peer_ref or source_ref == peer_ref:
        raise ValueError("Missing or invalid fleet route identity.")
    return hashlib.sha256(
        json.dumps(["meridian.peer-route/v1", fleet_id, source_ref, peer_ref], separators=(",", ":")).encode()
    ).hexdigest()


def classify_status(
    output: str, *, source: str, peer: str, owner: str, bundle_hash: str, unit_hash: str
) -> ManagedRouteStatus:
    """Classify positive evidence; no match on appearance alone grants ownership."""
    if len(output) > 100_000:
        raise ValueError("Oversized peer route evidence.")
    raw = json.loads(output)
    if not isinstance(raw, dict) or set(raw) != {"boot", "record", "routes", "bundle", "unit"}:
        raise ValueError("Incomplete peer route evidence.")
    boot = raw["boot"]
    if not isinstance(boot, str) or not re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot
    ):
        raise ValueError("Invalid boot identity.")
    for key in ("bundle", "unit"):
        if raw[key] is not None and (not isinstance(raw[key], str) or not re.fullmatch(r"[0-9a-f]{64}", raw[key])):
            raise ValueError("Invalid artifact evidence.")
    if raw["bundle"] is None and raw["unit"] is None:
        worker = "not installed"
    elif raw["bundle"] == bundle_hash and raw["unit"] == unit_hash:
        worker = "artifact contents match (service enablement not checked)"
    else:
        worker = "incomplete or different artifacts"
    routes = raw["routes"]
    if not isinstance(routes, list) or any(not isinstance(row, dict) for row in routes):
        raise ValueError("Invalid route evidence.")
    record = raw["record"]
    if record is None:
        if routes:
            return ManagedRouteStatus("conflict", "Exact route exists without an ownership journal.", worker)
        return ManagedRouteStatus("unmanaged", "No managed route and no exact host route.", worker)
    if not isinstance(record, str):
        raise ValueError("Invalid journal evidence.")
    journal = PeerRouteJournal.decode(record.encode())
    if journal.owner_id != owner or journal.review.peer != peer or journal.review.source != source:
        return ManagedRouteStatus("conflict", "Journal does not belong to this fleet and direction.", worker)
    route_state = journal.state(json.dumps(routes), boot)
    if route_state is PeerRouteState.CONFLICT:
        return ManagedRouteStatus("conflict", "Exact route is foreign, changed or lacks current-boot ownership.", worker)
    params = f"MTU {journal.review.mtu}, MSS {journal.review.advmss}"
    if journal.phase == "committed":
        if journal.boot_id != boot:
            return ManagedRouteStatus("restore-pending", f"Committed intent from a previous boot; {params}.", worker)
        if route_state is PeerRouteState.OWNED:
            return ManagedRouteStatus("committed", f"Exact route matches current-boot committed ownership; {params}.", worker)
        return ManagedRouteStatus("drift", "Committed exact route is missing in the current boot.", worker)
    if journal.phase == "failed":
        return ManagedRouteStatus("failed", f"Restoration failed; exact route absent; {params}.", worker)
    if journal.phase == "retiring":
        return ManagedRouteStatus("retiring", f"Retirement pending; exact route {route_state.value}.", worker)
    return ManagedRouteStatus(
        "pending", f"{journal.phase.capitalize()} attempt; exact route {route_state.value}; rollback timer not checked.", worker
    )


def check_peer_route_status(
    conn: ServerConnection, source: str, peer: str, owner: str
) -> VerificationCheck:
    from meridian.diagnostics.evidence import finding, finish_check
    from meridian.ssh import SSHError

    started = time.monotonic()
    source, peer = peer_ipv4(source), peer_ipv4(peer)
    try:
        result = conn.run(shlex.join(("python3", "-I", "-c", REMOTE_STATUS, peer)), timeout=20)
        if result.returncode != 0:
            raise ValueError("Remote observation failed.")
        status = classify_status(
            result.stdout, source=source, peer=peer, owner=owner,
            bundle_hash=hashlib.sha256(worker_bundle()).hexdigest(),
            unit_hash=hashlib.sha256(RESTORE_UNIT.encode()).hexdigest(),
        )
    except (OSError, SSHError, ValueError):
        evidence = finding(
            "PEER_MTU_STATUS", "skipped", f"{peer}: managed route evidence unavailable.",
            "Check root SSH, Python 3, iproute2, and journal permissions; retry after any concurrent attempt.",
        )
    else:
        verdict: VerificationStatus = (
            "passed" if status.state == "unmanaged" and status.worker == "not installed"
            else "warning"
        )
        evidence = finding(
            "PEER_MTU_STATUS", verdict,
            f"{peer}: {status.state.upper()}. {status.detail} Worker: {status.worker}. No changes.",
            "" if verdict == "passed" else "Inspect the journal and service state before taking action; no apply enabled.",
        )
    return finish_check("peer_mtu_status", "Managed IPv4 peer route", [evidence], started)
