"""First-time, explicitly requested DEV relay host monitor installation.

The monitor runs as an isolated unprivileged service, with its own bootstrap
and state. It does not own Realm, Xray, routes, firewall rules or normal agents.
Failures leave evidence for inspection; no automatic re-enrollment or cleanup.
"""

from __future__ import annotations

import shlex
import time
from collections.abc import Callable
from dataclasses import dataclass

from pydantic import ValidationError

from meridian.cluster import ClusterConfig
from meridian.control.client import ControlClient, ControlServiceNotFound
from meridian.control.models import NodeStatus
from meridian.control_artifacts import agent_binary
from meridian.core.agent_protocol import AgentBootstrap
from meridian.reconciler.relay_monitor_preflight import (
    MONITOR_BINARY,
    MONITOR_STATE,
    MONITOR_UNIT,
    MONITOR_UNIT_PATH,
    RelayMonitorPreview,
    preview_relay_monitor,
)
from meridian.reconciler.resources import ResourceReconcileError
from meridian.ssh import CommandResult, ServerConnection

BOOTSTRAP = MONITOR_STATE + "/bootstrap.json"


@dataclass(frozen=True)
class RelayMonitorInstalled:
    node_id: str
    agent_version: str
    capacity_status: str
    realm_units: tuple[str, ...]


def render_monitor_unit() -> str:
    return (
        "[Unit]\nDescription=Host telemetry agent\nAfter=network-online.target\nWants=network-online.target\n\n"
        "[Service]\n"
        f"ExecStart={MONITOR_BINARY} run --bootstrap {BOOTSTRAP} --state-dir {MONITOR_STATE}\n"
        "DynamicUser=yes\nUser=netmon\nStateDirectory=netmon\nStateDirectoryMode=0700\n"
        "UMask=0077\nNoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\n"
        "ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n"
        "ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n"
        "RestrictSUIDSGID=yes\nRestrictNamespaces=yes\n"
        "Restart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"
    )


def _require(result: CommandResult, step: str) -> None:
    if result.returncode != 0:
        raise ResourceReconcileError(
            f"Relay monitor install stopped at {step}. Inspect existing state; do not retry blindly."
        )


def _report_ready(status: NodeStatus | None, preview: RelayMonitorPreview) -> bool:
    return bool(
        status is not None and status.node_id == preview.node_id and status.runtime_available()
        and status.agent_version == preview.agent_version and status.runtime is not None
        and status.runtime.versions.xray is None and status.revision is None and status.spec_sha256 is None
        and status.applied is None and status.reported is None and not status.failed
        and status.capacity.status == "current"
    )


def _realm_active(conn: ServerConnection, preview: RelayMonitorPreview) -> None:
    for unit in preview.realm_units:
        state = conn.run(f"systemctl is-active {shlex.quote(unit)}", timeout=15)
        if state.returncode != 0 or state.stdout.strip() != "active":
            raise ResourceReconcileError(f"Reviewed Realm hop {unit} is not confirmed active.")


def install_relay_monitor(
    cluster: ClusterConfig,
    client: ControlClient,
    conn: ServerConnection,
    reviewed: RelayMonitorPreview,
    *,
    prepare_checks: Callable[[], None] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> RelayMonitorInstalled:
    """Recheck a confirmed preview, enroll once, then enable only after telemetry is observed."""
    fresh = preview_relay_monitor(cluster, client, conn, reviewed.server_ref)
    if fresh != reviewed:
        raise ResourceReconcileError("Relay preflight changed; review it again.")
    if not fresh.agent_version:
        raise ResourceReconcileError("The agent build must identify its version.")
    binary = agent_binary(fresh.architecture)
    if binary.sha256 != fresh.agent_sha256 or binary.version != fresh.agent_version:
        raise ResourceReconcileError("Agent build changed after review.")
    for database in ("passwd", "group"):
        account = conn.run(f"getent {database} netmon", timeout=15)
        if account.returncode != 2 or account.stdout.strip():
            raise ResourceReconcileError("A local netmon account exists or could not be inspected.")
    # Validate exactly the URL the ordinary agent bootstrap uses before any credential is created.
    ca = client.fleet_authority().ca_sha256
    try:
        AgentBootstrap(
            service_url=cluster.panel.url.rstrip("/"), fleet_id=cluster.fleet_id,
            node_id=fresh.node_id, enrollment_token=None, token_expires_at=None,
            ca_sha256=ca, tls_pin_sha256=None,
        )
    except ValidationError:
        raise ResourceReconcileError("The saved service bootstrap is invalid; inspect configuration privately.") from None
    try:
        # A distinct route is required: old control services cannot mint a workload token by mistake.
        grant = client.grant_host_monitor_enrollment(fresh.node_id, fresh.revision)
    except ControlServiceNotFound as exc:
        raise ResourceReconcileError(
            "Control service does not support monitor enrollment; update it through a reviewed apply first."
        ) from exc
    if grant.node_id != fresh.node_id or grant.ca_sha256 != ca:
        raise ResourceReconcileError("Monitor enrollment identity does not match the reviewed fleet.")
    try:
        bootstrap = AgentBootstrap(
            service_url=cluster.panel.url.rstrip("/"), fleet_id=cluster.fleet_id,
            node_id=fresh.node_id, enrollment_token=grant.enrollment_token,
            token_expires_at=grant.token_expires_at, ca_sha256=ca, tls_pin_sha256=None,
        )
    except ValidationError:
        raise ResourceReconcileError("Monitor grant could not form a valid private bootstrap.") from None
    # Reserve the state directory exclusively; no replacing an earlier/partial installation.
    _require(conn.run(f"mkdir -m 700 {MONITOR_STATE}", timeout=15), "reserve private state")
    _require(conn.put_bytes(MONITOR_BINARY, binary.data, mode="755", timeout=180), "upload binary")
    digest = conn.run(f"sha256sum {MONITOR_BINARY}", timeout=30)
    _require(digest, "verify binary digest")
    if digest.stdout.split()[:1] != [fresh.agent_sha256]:
        raise ResourceReconcileError("Installed monitor binary digest differs; do not start it.")
    _require(
        conn.put_text(BOOTSTRAP, bootstrap.model_dump_json(indent=2) + "\n",
                      mode="600", sensitive=True, timeout=15),
        "write private bootstrap",
    )
    _require(conn.put_text(MONITOR_UNIT_PATH, render_monitor_unit(), mode="644", timeout=15), "install monitor unit")
    if prepare_checks is not None:
        prepare_checks()
    _realm_active(conn, fresh)
    _require(conn.run(f"systemctl daemon-reload && systemctl start {MONITOR_UNIT}", timeout=45), "start monitor only")
    for _ in range(40):
        status = client.node(fresh.node_id)
        if _report_ready(status, fresh):
            _realm_active(conn, fresh)
            _require(conn.run(f"systemctl is-active --quiet {MONITOR_UNIT}", timeout=15), "verify running monitor")
            _require(conn.run(f"systemctl enable {MONITOR_UNIT}", timeout=30), "enable monitor on boot")
            _realm_active(conn, fresh)
            return RelayMonitorInstalled(fresh.node_id, fresh.agent_version, "current", fresh.realm_units)
        sleep(3)
    raise ResourceReconcileError(
        "Monitor did not send verified host telemetry before timeout. It has not been enabled on boot. "
        "Inspect netmon.service and the registered monitor identity before taking further action."
    )
