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
REMOTE_EVIDENCE = r"""
import fcntl, hashlib, ipaddress, json, os, pathlib, stat, subprocess, sys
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
def collect_evidence(peer, include_restore):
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
    evidence = {"boot": boot, "record": record.decode("utf-8") if record is not None else None,
                "routes": json.loads(routes), "bundle": digest(bundle), "unit": digest(unit)}
    # Optional for compatibility with the DEV controller's ownership-only snapshot.
    if include_restore:
        evidence["restore"] = None
        if bundle is not None and unit is not None:
            try:
                result = subprocess.run(
                    ["systemctl", "show", "netmtu-restore@" + peer + ".service", "--all",
                     "--property=LoadState,FragmentPath,DropInPaths,UnitFileState,ActiveState,Job,NeedDaemonReload"],
                    capture_output=True, text=True, timeout=5,
                )
                if result.returncode == 0 and len(result.stdout) <= 8192:
                    evidence["restore"] = result.stdout
            except (OSError, subprocess.SubprocessError, UnicodeError):
                pass
    return evidence
"""

REMOTE_STATUS = REMOTE_EVIDENCE + r"""
if os.geteuid() != 0:
    raise SystemExit("Root privileges required.")
peer = str(ipaddress.IPv4Address(sys.argv[1]))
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
    evidence = collect_evidence(peer, len(sys.argv) == 3 and sys.argv[2] == "--restore-unit")
    if fd is None:
        try:
            lock_path.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError("Peer lock appeared during inspection")
    print(json.dumps(evidence))
finally:
    if fd is not None:
        os.close(fd)
"""


@dataclass(frozen=True)
class ManagedRouteStatus:
    state: str
    detail: str
    worker: str
    restore: str = "not checked"

    @property
    def healthy(self) -> bool:
        """Only a verified route and its expected restore state constitute success."""
        if self.state == "unmanaged":
            return self.worker == "not installed" or (
                self.worker == "artifact contents match" and self.restore == "disabled"
            )
        return self.state == "committed" and self.worker == "artifact contents match" and self.restore == "enabled"

    @property
    def inconclusive(self) -> bool:
        return (
            self.state in ("committed", "unmanaged")
            and self.worker.startswith("artifact contents match")
            and self.restore in ("unavailable", "not checked")
        )


def restore_unit_state(properties: str) -> str:
    """Validate the effective inactive systemd unit, not just its on-disk template."""
    if len(properties) > 8192:
        raise ValueError("Oversized restore unit evidence.")
    values: dict[str, str] = {}
    for line in properties.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in values:
            raise ValueError("Invalid restore unit evidence.")
        values[key] = value
    if (
        values.get("LoadState") != "loaded"
        or values.get("FragmentPath") != "/etc/systemd/system/netmtu-restore@.service"
        or values.get("DropInPaths") != ""
        or values.get("ActiveState") != "inactive"
        or values.get("Job") not in ("", "0")
        or values.get("NeedDaemonReload") != "no"
        or values.get("UnitFileState") not in ("disabled", "enabled")
    ):
        raise ValueError("Restore unit is not the expected inactive, unmodified unit.")
    return values["UnitFileState"]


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
    required = {"boot", "record", "routes", "bundle", "unit"}
    if not isinstance(raw, dict) or set(raw) not in (required, required | {"restore"}):
        raise ValueError("Incomplete peer route evidence.")
    boot = raw["boot"]
    if not isinstance(boot, str) or not re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot
    ):
        raise ValueError("Invalid boot identity.")
    for key in ("bundle", "unit"):
        if raw[key] is not None and (not isinstance(raw[key], str) or not re.fullmatch(r"[0-9a-f]{64}", raw[key])):
            raise ValueError("Invalid artifact evidence.")
    restore = "not checked"
    if raw["bundle"] is None and raw["unit"] is None:
        worker = "not installed"
        restore = "not installed"
    elif raw["bundle"] == bundle_hash and raw["unit"] == unit_hash:
        worker = "artifact contents match (service enablement not checked)"
        if "restore" in raw:
            worker = "artifact contents match"
            properties = raw["restore"]
            if properties is None:
                restore = "unavailable"
            elif not isinstance(properties, str):
                raise ValueError("Invalid restore unit evidence.")
            else:
                try:
                    restore = restore_unit_state(properties)
                except ValueError:
                    restore = "unverified"
    else:
        worker = "incomplete or different artifacts"

    def result(state: str, detail: str) -> ManagedRouteStatus:
        return ManagedRouteStatus(state, detail, worker, restore)

    routes = raw["routes"]
    if not isinstance(routes, list) or any(not isinstance(row, dict) for row in routes):
        raise ValueError("Invalid route evidence.")
    record = raw["record"]
    if record is None:
        if routes:
            return result("conflict", "Exact route exists without an ownership journal.")
        return result("unmanaged", "No managed route and no exact host route.")
    if not isinstance(record, str):
        raise ValueError("Invalid journal evidence.")
    journal = PeerRouteJournal.decode(record.encode())
    if journal.owner_id != owner or journal.review.peer != peer or journal.review.source != source:
        return result("conflict", "Journal does not belong to this fleet and direction.")
    route_state = journal.state(json.dumps(routes), boot)
    if route_state is PeerRouteState.CONFLICT:
        return result("conflict", "Exact route is foreign, changed or lacks current-boot ownership.")
    params = f"MTU {journal.review.mtu}, MSS {journal.review.advmss}"
    if journal.phase == "committed":
        if journal.boot_id != boot:
            return result("restore-pending", f"Committed intent from a previous boot; {params}.")
        if route_state is PeerRouteState.OWNED:
            return result("committed", f"Exact route matches current-boot committed ownership; {params}.")
        return result("drift", "Committed exact route is missing in the current boot.")
    if journal.phase == "failed":
        return result("failed", f"Restoration failed; exact route absent; {params}.")
    if journal.phase == "retiring":
        return result("retiring", f"Retirement pending; exact route {route_state.value}.")
    return result(
        "pending", f"{journal.phase.capitalize()} attempt; exact route {route_state.value}; rollback timer not checked."
    )


def check_peer_route_status(
    conn: ServerConnection, source: str, peer: str, owner: str
) -> VerificationCheck:
    from meridian.diagnostics.evidence import finding, finish_check
    from meridian.ssh import SSHError

    started = time.monotonic()
    source, peer = peer_ipv4(source), peer_ipv4(peer)
    try:
        result = conn.run(shlex.join(("python3", "-I", "-c", REMOTE_STATUS, peer, "--restore-unit")), timeout=25)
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
        verdict: VerificationStatus = "passed" if status.healthy else "skipped" if status.inconclusive else "warning"
        detail = f"{peer}: {status.state.upper()}. {status.detail} Worker: {status.worker}."
        if status.restore != "not installed":
            detail += f" Boot restore: {status.restore}."
        evidence = finding(
            "PEER_MTU_STATUS", verdict,
            detail + " No changes.",
            "" if verdict == "passed" else "Inspect the journal and service state before taking action; no apply enabled.",
        )
    return finish_check("peer_mtu_status", "Managed IPv4 peer route", [evidence], started)
