"""Read-only admission for updating a previously installed standalone relay monitor.

This preview never stages a binary, writes configuration, restarts or enrolls.
A partial install or an unmanaged service is not an upgrade candidate.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import time
from dataclasses import dataclass

from meridian.cluster import ClusterConfig
from meridian.control.client import ControlClient
from meridian.control.models import NodeStatus
from meridian.control_artifacts import agent_binary
from meridian.reconciler.relay_monitor_install import BOOTSTRAP, render_monitor_unit
from meridian.reconciler.relay_monitor_preflight import (
    MONITOR_BINARY,
    MONITOR_STATE,
    MONITOR_UNIT,
    MONITOR_UNIT_PATH,
    reviewed_relay_topology,
)
from meridian.reconciler.resources import ResourceReconcileError
from meridian.ssh import ServerConnection

REALM_CONFIG_DIR = "/etc/netmon"
REALM_CONFIG = REALM_CONFIG_DIR + "/realm-units"
STAGED_BINARY = MONITOR_BINARY + ".new"
PREVIOUS_BINARY = MONITOR_BINARY + ".prev-process"
ROLLBACK_BINARY = MONITOR_BINARY + ".rollback"
_CONFLICTS = (
    STAGED_BINARY, PREVIOUS_BINARY, PREVIOUS_BINARY + ".tmp", ROLLBACK_BINARY,
    MONITOR_UNIT_PATH + ".d", "/run/systemd/system/netmon.service",
    "/run/systemd/system/netmon.service.d",
)


@dataclass(frozen=True)
class RelayMonitorUpgradePreview:
    server_ref: str
    node_id: str
    revision: int
    architecture: str
    current_version: str
    current_sha256: str
    target_version: str
    target_sha256: str
    realm_units: tuple[str, ...]
    reuse_units: bool = False


def _refuse(message: str) -> ResourceReconcileError:
    return ResourceReconcileError(message, category="user")


def _read(conn: ServerConnection, command: str, what: str, *, sensitive: bool = False) -> str:
    result = conn.run(command, timeout=30, sensitive=sensitive)
    if result.returncode != 0:
        raise _refuse(f"Could not confirm {what}; no monitor upgrade is authorized.")
    return result.stdout.strip()


def _report_problem(status: NodeStatus | None, node_id: str) -> tuple[str, bool]:
    """Return a safe diagnostic and whether another telemetry sample could resolve it."""
    if status is None:
        return "monitor not found", False
    if status.node_id != node_id:
        return "node_id mismatch", False
    for field in ("revision", "spec_sha256", "applied", "reported"):
        if getattr(status, field) is not None:
            return f"{field} is set", False
    if status.failed:
        return "failed resources present", False
    if status.runtime is not None and status.runtime.versions.xray is not None:
        return "Xray version present", False
    if not status.agent_version:
        return "agent version missing", False
    if status.runtime is None:
        return "runtime missing", True
    if status.runtime.versions.agent != status.agent_version:
        return "agent and runtime versions differ", False
    if not status.runtime_available():
        return "runtime stale or agent offline", True
    if status.capacity.status != "current":
        return f"capacity={status.capacity.status}", True
    return "", False


def _status(client: ControlClient, node_id: str) -> NodeStatus:
    for attempt in range(19):
        status = client.node(node_id)
        problem, transient = _report_problem(status, node_id)
        if not problem and status is not None:
            return status
        if not transient or attempt == 18:
            raise _refuse(f"Expected a fresh host-only report: {problem} (sample {attempt + 1}).")
        time.sleep(5)
    raise AssertionError("unreachable")


def _is_host_report(status: NodeStatus | None, node_id: str) -> bool:
    return not _report_problem(status, node_id)[0]


def _version(version: str) -> tuple[int, int, int]:
    match = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)(?:\+[a-zA-Z0-9._-]+)?", version)
    if match is None:
        raise _refuse("Monitor build version is not recognizable.")
    return int(match[1]), int(match[2]), int(match[3])


def _digest(conn: ServerConnection, path: str) -> str:
    words = _read(conn, "sha256sum " + shlex.quote(path), "the monitor artifact digest").split()
    if not words or not re.fullmatch(r"[a-f0-9]{64}", words[0]):
        raise _refuse("Monitor artifact digest is unavailable.")
    return words[0]


def _root_file(conn: ServerConnection, path: str, mode: str) -> None:
    quoted = shlex.quote(path)
    value = _read(
        conn, f"test -f {quoted} && test ! -L {quoted} && stat -c '%u:%g:%a' {quoted}",
        "the monitor artifact ownership and mode",
    )
    if value != "0:0:" + mode:
        raise _refuse("Monitor artifact ownership or mode differs from the original installer.")


def _pid(conn: ServerConnection, *, drop_in: str = "") -> str:
    text = _read(
        conn,
        f"systemctl show --all -p MainPID -p LoadState -p ActiveState -p SubState "
        f"-p UnitFileState -p FragmentPath -p DropInPaths -p NeedDaemonReload {MONITOR_UNIT}",
        "the original active monitor unit",
    )
    properties = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    required = {
        "LoadState": "loaded", "ActiveState": "active", "SubState": "running",
        "UnitFileState": "enabled", "FragmentPath": MONITOR_UNIT_PATH,
        "DropInPaths": drop_in, "NeedDaemonReload": "no",
    }
    pid = properties.get("MainPID", "")
    if any(properties.get(key) != value for key, value in required.items()) or not re.fullmatch(
        r"[1-9][0-9]*", pid,
    ):
        raise _refuse("Monitor unit is not the expected active, enabled, unmodified service.")
    return pid


def _self_check(conn: ServerConnection, path: str, node_id: str, expected_version: str) -> None:
    text = _read(
        conn, f"{shlex.quote(path)} check --bootstrap {BOOTSTRAP} --state-dir {MONITOR_STATE}",
        "the existing monitor identity and state", sensitive=True,
    )
    try:
        report = json.loads(text)
    except ValueError:
        raise _refuse("Monitor self-check did not produce identity evidence.") from None
    if (
        not isinstance(report, dict) or report.get("node_id") != node_id
        or report.get("enrolled") is not True or report.get("version") != expected_version
        or "held_verifies" not in report or report["held_verifies"] is not None
    ):
        raise _refuse("Monitor self-check identity, version or held state does not match the reviewed relay.")


def _realm_evidence(conn: ServerConnection, units: tuple[str, ...]) -> None:
    if not units or len(units) > 32:
        raise _refuse("Reviewed Realm unit count is outside the agent's supported bounds.")
    for unit in units:
        if not re.fullmatch(r"netfwd-[a-f0-9]{16}\.service", unit):
            raise _refuse("Unexpected Realm service name in reviewed bindings.")
        path = "/system.slice/" + unit
        actual = _read(
            conn, f"systemctl show --property=ControlGroup --value {shlex.quote(unit)}",
            "the reviewed Realm cgroup",
        )
        if actual != path:
            raise _refuse("Realm cgroup does not match the supported layout.")
        events = _read(
            conn, "runuser -u netmon -- cat " + shlex.quote("/sys/fs/cgroup" + path + "/cgroup.events"),
            "Realm process evidence as the unprivileged monitor user",
        )
        populated = [line for line in events.splitlines() if line.startswith("populated ")]
        frozen = [line for line in events.splitlines() if line.startswith("frozen ")]
        if populated != ["populated 1"] or frozen != ["frozen 0"]:
            raise _refuse("Realm is not confirmed populated and unfrozen.")


def verify_allowlist(conn: ServerConnection, units: tuple[str, ...]) -> None:
    meta = _read(
        conn, "test -d /etc/netmon && test ! -L /etc/netmon && stat -c '%u:%g:%a' /etc/netmon",
        "monitor directory",
    )
    if meta != "0:0:755":
        raise _refuse("Unexpected monitor directory ownership or mode.")
    _root_file(conn, REALM_CONFIG, "644")
    expected = "".join(unit + "\n" for unit in units)
    if _digest(conn, REALM_CONFIG) != hashlib.sha256(expected.encode()).hexdigest():
        raise _refuse("Installed allowlist differs from the reviewed Realm units.")


def preview_relay_monitor_upgrade(
    cluster: ClusterConfig, client: ControlClient, conn: ServerConnection, server_ref: str,
) -> RelayMonitorUpgradePreview:
    review = reviewed_relay_topology(cluster, client, server_ref)
    node_id, revision, units = review
    status = _status(client, node_id)
    current_version = status.agent_version
    if current_version is None:
        raise _refuse("The current monitor version is unknown.")
    if _read(conn, "id -u", "root SSH inspection") != "0":
        raise _refuse("Root SSH inspection is required for monitor upgrade admission.")
    reuse_units = _version(current_version) >= (0, 2, 21)
    if reuse_units:
        verify_allowlist(conn, units)
    conflicts = _CONFLICTS if reuse_units else (*_CONFLICTS, REALM_CONFIG_DIR, MONITOR_BINARY + ".prev")
    paths = " ".join(shlex.quote(path) for path in conflicts)
    if _read(
        conn,
        f'for path in {paths}; do if test -e "$path" || test -L "$path"; then printf "%s\\n" "$path"; fi; done',
        "absence of previous upgrade artifacts",
    ):
        raise _refuse("Existing upgrade or configuration artifacts found; inspect instead of replacing them.")
    _root_file(conn, MONITOR_BINARY, "755")
    _root_file(conn, MONITOR_UNIT_PATH, "644")
    if _digest(conn, MONITOR_UNIT_PATH) != hashlib.sha256(render_monitor_unit().encode()).hexdigest():
        raise _refuse("Installed monitor unit differs from the original installer.")
    pid = _pid(conn)
    digest = _digest(conn, MONITOR_BINARY)
    if _digest(conn, f"/proc/{pid}/exe") != digest:
        raise _refuse("Running monitor and installed binary differ.")
    _self_check(conn, MONITOR_BINARY, node_id, current_version)
    _realm_evidence(conn, units)
    arch = _read(conn, "uname -m", "the relay architecture")
    target = agent_binary(arch)
    if (
        _version(target.version) < (0, 2, 21) or _version(target.version) < _version(current_version)
        or target.version == current_version or target.sha256 == digest
    ):
        raise _refuse("Build a distinct, non-downgrade agent with Realm process support first.")
    final_status = _status(client, node_id)
    if reviewed_relay_topology(cluster, client, server_ref) != review:
        raise _refuse("The reviewed relay changed during preflight.")
    if final_status.agent_version != current_version or _pid(conn) != pid:
        raise _refuse("The monitor changed during preflight.")
    if _digest(conn, MONITOR_BINARY) != digest or _digest(conn, f"/proc/{pid}/exe") != digest:
        raise _refuse("The monitor binary changed during preflight.")
    return RelayMonitorUpgradePreview(
        server_ref, node_id, revision, arch, current_version, digest, target.version, target.sha256, units, reuse_units,
    )
