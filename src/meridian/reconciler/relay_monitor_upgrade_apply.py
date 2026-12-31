"""First explicit upgrade of an installed DEV relay monitor, preserving its identity.

The existing monitor unit, enrollment and Realm are never changed. Stage only
the new monitor executable and reviewed process-check configuration. Keep the
old image for rollback; unknown SSH/API outcomes stop without blind retries.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import NoReturn

from meridian.cluster import ClusterConfig
from meridian.control.client import ControlClient
from meridian.control_artifacts import agent_binary
from meridian.core.errors import MeridianError
from meridian.reconciler import relay_monitor_upgrade as admission
from meridian.reconciler.resources import ResourceReconcileError, UnknownResourceOutcome
from meridian.ssh import CommandResult, ServerConnection

REPORT_TIMEOUT = 120.0
POLL_INTERVAL = 2.0


@dataclass(frozen=True)
class RelayMonitorUpgraded:
    node_id: str
    agent_version: str
    realm_process_status: str
    previous_sha256: str
    previous_binary: str


def _done(result: CommandResult, step: str) -> None:
    if result.returncode in (124, 255):
        raise UnknownResourceOutcome(f"Monitor upgrade outcome unknown at {step}; inspect before retrying.")
    if result.returncode != 0:
        raise ResourceReconcileError(f"Monitor upgrade stopped at {step}; staging evidence retained.")


def _require_digest(conn: ServerConnection, path: str, expected: str) -> None:
    if admission._digest(conn, path) != expected:
        raise ResourceReconcileError("Monitor artifact digest changed; inspect without retrying.")


def _unit_unchanged(conn: ServerConnection) -> None:
    admission._root_file(conn, admission.MONITOR_UNIT_PATH, "644")
    _require_digest(
        conn, admission.MONITOR_UNIT_PATH, hashlib.sha256(admission.render_monitor_unit().encode()).hexdigest(),
    )
    text = admission._read(
        conn,
        f"systemctl show --all -p FragmentPath -p DropInPaths -p NeedDaemonReload {admission.MONITOR_UNIT}",
        "loaded monitor unit",
    )
    properties = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    if properties != {
        "FragmentPath": admission.MONITOR_UNIT_PATH, "DropInPaths": "", "NeedDaemonReload": "no",
    }:
        raise ResourceReconcileError("Monitor unit changed; refusing to restart an unreviewed service.")


def _stage(
    conn: ServerConnection, preview: admission.RelayMonitorUpgradePreview,
) -> None:
    target = agent_binary(preview.architecture)
    if (target.version, target.sha256) != (preview.target_version, preview.target_sha256):
        raise ResourceReconcileError("Monitor build changed after review.")
    if hashlib.sha256(target.data).hexdigest() != target.sha256:
        raise ResourceReconcileError("Monitor build bytes do not match the reviewed digest.")
    config = "".join(unit + "\n" for unit in preview.realm_units)
    # Reserve the new root-owned directory exclusively before any upload.
    _done(conn.run(f"mkdir -m 755 -- {admission.REALM_CONFIG_DIR}", timeout=15), "reserve configuration")
    directory = admission._read(
        conn,
        f"test -d {admission.REALM_CONFIG_DIR} && test ! -L {admission.REALM_CONFIG_DIR} "
        f"&& stat -c '%u:%g:%a' {admission.REALM_CONFIG_DIR}",
        "root-owned monitor configuration directory",
    )
    if directory != "0:0:755":
        raise ResourceReconcileError("Monitor configuration directory is not root-owned mode 755.")
    _done(conn.put_text(admission.REALM_CONFIG, config, mode="644", timeout=15), "stage Realm unit allowlist")
    admission._root_file(conn, admission.REALM_CONFIG, "644")
    _require_digest(conn, admission.REALM_CONFIG, hashlib.sha256(config.encode()).hexdigest())
    # Prove the existing dynamic user can read the configuration before swapping.
    readback = admission._read(
        conn, f"runuser -u netmon -- cat {admission.REALM_CONFIG}", "monitor configuration read access",
    )
    if readback != config.strip():
        raise ResourceReconcileError("Netmon cannot read the reviewed configuration.")
    _done(conn.run(
        f"test ! -e {admission.STAGED_BINARY} && test ! -L {admission.STAGED_BINARY}", timeout=15,
    ), "confirm absent staging binary")
    _done(
        conn.put_bytes(admission.STAGED_BINARY, target.data, mode="755", timeout=180),
        "stage monitor binary",
    )
    admission._root_file(conn, admission.STAGED_BINARY, "755")
    _require_digest(conn, admission.STAGED_BINARY, preview.target_sha256)
    admission._self_check(conn, admission.STAGED_BINARY, preview.node_id, preview.target_version)


def _keep_previous(conn: ServerConnection, preview: admission.RelayMonitorUpgradePreview) -> None:
    pid = admission._pid(conn)
    _require_digest(conn, admission.MONITOR_BINARY, preview.current_sha256)
    _require_digest(conn, f"/proc/{pid}/exe", preview.current_sha256)
    temporary = admission.PREVIOUS_BINARY + ".tmp"
    _done(conn.run(
        f"test ! -e {temporary} && test ! -L {temporary} && "
        f"test ! -e {admission.PREVIOUS_BINARY} && test ! -L {admission.PREVIOUS_BINARY} && "
        f"cp /proc/{pid}/exe {temporary} && chmod 755 {temporary}",
        timeout=30,
    ), "keep running image")
    admission._root_file(conn, temporary, "755")
    _require_digest(conn, temporary, preview.current_sha256)
    _done(conn.run(
        f"test ! -e {admission.PREVIOUS_BINARY} && test ! -L {admission.PREVIOUS_BINARY} && "
        f"mv -T {temporary} {admission.PREVIOUS_BINARY}", timeout=15,
    ), "publish previous image")
    _require_digest(conn, admission.PREVIOUS_BINARY, preview.current_sha256)


def _wait(
    conn: ServerConnection, client: ControlClient, preview: admission.RelayMonitorUpgradePreview,
    *, version: str, digest: str, previous_observed_at: str, require_realm: bool,
    sleep: Callable[[float], None], clock: Callable[[], float],
) -> bool:
    deadline = clock() + REPORT_TIMEOUT
    while True:
        try:
            status = client.node(preview.node_id)
            if (
                admission._is_host_report(status, preview.node_id) and status is not None
                and status.runtime is not None and status.runtime.versions.agent == version
                and status.agent_version == version and status.runtime.observed_at != previous_observed_at
            ):
                checks = [check for check in status.runtime.health.checks if check.name == "realm-processes"]
                if not require_realm or (len(checks) == 1 and checks[0].status == "pass"):
                    # A confirmed stopped service is not readiness, but unavailable
                    # SSH evidence must never be treated as a failed restart.
                    running = admission._read(
                        conn, f"systemctl show -p MainPID --value {admission.MONITOR_UNIT}",
                        "monitor main process",
                    )
                    if running != "0":
                        pid = admission._pid(conn)
                        if admission._digest(conn, f"/proc/{pid}/exe") == digest:
                            return True
        except MeridianError:
            raise UnknownResourceOutcome(
                "Monitor report or running image could not be observed; inspect before retrying."
            ) from None
        if clock() >= deadline:
            return False
        sleep(POLL_INTERVAL)


def _rollback(
    conn: ServerConnection, client: ControlClient, preview: admission.RelayMonitorUpgradePreview,
    *, sleep: Callable[[float], None], clock: Callable[[], float],
) -> NoReturn:
    try:
        before = client.node(preview.node_id)
    except MeridianError:
        raise UnknownResourceOutcome("Could not observe monitor before rollback; inspect.") from None
    previous_observed_at = before.runtime.observed_at if before is not None and before.runtime is not None else ""
    # Only a successfully observed swap of our own target permits restoration.
    _unit_unchanged(conn)
    admission._root_file(conn, admission.PREVIOUS_BINARY, "755")
    _require_digest(conn, admission.PREVIOUS_BINARY, preview.current_sha256)
    _require_digest(conn, admission.MONITOR_BINARY, preview.target_sha256)
    _done(conn.run(
        f"test ! -e {admission.ROLLBACK_BINARY} && test ! -L {admission.ROLLBACK_BINARY} && "
        f"cp {admission.PREVIOUS_BINARY} {admission.ROLLBACK_BINARY} && chmod 755 {admission.ROLLBACK_BINARY}",
        timeout=30,
    ), "stage rollback image")
    _require_digest(conn, admission.ROLLBACK_BINARY, preview.current_sha256)
    _unit_unchanged(conn)
    _done(conn.run(
        f"mv -T {admission.ROLLBACK_BINARY} {admission.MONITOR_BINARY}", timeout=15,
    ), "restore previous image")
    admission._root_file(conn, admission.MONITOR_BINARY, "755")
    _require_digest(conn, admission.MONITOR_BINARY, preview.current_sha256)
    _done(conn.run(f"systemctl restart {admission.MONITOR_UNIT}", timeout=60), "restart previous monitor")
    if not _wait(
        conn, client, preview, version=preview.current_version, digest=preview.current_sha256,
        previous_observed_at=previous_observed_at, require_realm=False, sleep=sleep, clock=clock,
    ):
        raise UnknownResourceOutcome("Previous image restored but fresh monitor telemetry not confirmed; inspect.")
    # Keep the backup and allowlist for inspection. The old build ignores the allowlist.
    raise ResourceReconcileError(
        "New monitor did not prove readiness; previous monitor restored and reporting. "
        "Backup and configuration retained; inspect before another upgrade."
    )


def upgrade_relay_monitor(
    cluster: ClusterConfig, client: ControlClient, conn: ServerConnection,
    reviewed: admission.RelayMonitorUpgradePreview, *,
    sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
) -> RelayMonitorUpgraded:
    """Repeat the reviewed preflight, stage and verify the build, then restart only Netmon."""
    fresh = admission.preview_relay_monitor_upgrade(cluster, client, conn, reviewed.server_ref)
    if fresh != reviewed:
        raise ResourceReconcileError("Monitor preflight changed; review again without writing.")
    _stage(conn, fresh)
    if admission.reviewed_relay_topology(cluster, client, fresh.server_ref) != (
        fresh.node_id, fresh.revision, fresh.realm_units,
    ):
        raise ResourceReconcileError("Reviewed topology changed after staging; inspect staging evidence.")
    status = admission._status(client, fresh.node_id)
    if status.agent_version != fresh.current_version or status.runtime is None:
        raise ResourceReconcileError("Monitor changed after staging; inspect staging evidence.")
    previous_observed_at = status.runtime.observed_at
    admission._realm_evidence(conn, fresh.realm_units)
    _keep_previous(conn, fresh)
    if admission.reviewed_relay_topology(cluster, client, fresh.server_ref) != (
        fresh.node_id, fresh.revision, fresh.realm_units,
    ):
        raise ResourceReconcileError("Reviewed topology changed before swap; inspect staging evidence.")
    _unit_unchanged(conn)
    _require_digest(conn, admission.STAGED_BINARY, fresh.target_sha256)
    _require_digest(conn, admission.MONITOR_BINARY, fresh.current_sha256)
    _done(conn.run(
        f"mv -T {admission.STAGED_BINARY} {admission.MONITOR_BINARY}", timeout=15,
    ), "swap monitor binary")
    try:
        _require_digest(conn, admission.MONITOR_BINARY, fresh.target_sha256)
        _unit_unchanged(conn)
        restart = conn.run(f"systemctl restart {admission.MONITOR_UNIT}", timeout=60)
    except MeridianError:
        raise UnknownResourceOutcome(
            "Monitor binary swapped but restart could not be confirmed; inspect before retrying."
        ) from None
    if restart.returncode in (124, 255):
        raise UnknownResourceOutcome("New monitor restart outcome unknown; inspect before retrying.")
    if restart.returncode != 0 or not _wait(
        conn, client, fresh, version=fresh.target_version, digest=fresh.target_sha256,
        previous_observed_at=previous_observed_at, require_realm=True, sleep=sleep, clock=clock,
    ):
        _rollback(conn, client, fresh, sleep=sleep, clock=clock)
    return RelayMonitorUpgraded(
        fresh.node_id, fresh.target_version, "pass", fresh.current_sha256, admission.PREVIOUS_BINARY,
    )
