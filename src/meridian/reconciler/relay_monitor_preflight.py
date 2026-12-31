"""Read-only admission for a standalone relay's future host monitor.

No enrollment, writes, systemd mutations, or changes to Realm are performed.
A partial installation is not treated as an empty host.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from meridian.cluster import ClusterConfig
from meridian.control.client import ControlClient
from meridian.control.host_monitors import monitor_node_id, relay_monitor_candidates
from meridian.control_artifacts import agent_binary
from meridian.host_runtime import AGENT_BINARY, AGENT_CONFIG_DIR, AGENT_LIB_DIR, AGENT_STATE_DIR, AGENT_UNIT
from meridian.reconciler.resources import ResourceReconcileError
from meridian.reconciler.server_render import realm_service_name
from meridian.ssh import ServerConnection

MONITOR_UNIT = "netmon.service"
MONITOR_BINARY = "/usr/local/bin/netmon"
MONITOR_STATE = "/var/lib/netmon"
MONITOR_UNIT_PATH = "/etc/systemd/system/netmon.service"
_MONITOR_PRIVATE_STATE = "/var/lib/private/netmon"
_PATHS = (AGENT_BINARY, AGENT_CONFIG_DIR, AGENT_LIB_DIR, AGENT_STATE_DIR,
          MONITOR_BINARY, MONITOR_STATE, _MONITOR_PRIVATE_STATE, MONITOR_UNIT_PATH,
          MONITOR_UNIT_PATH + ".d", "/run/systemd/system/netmon.service", "/run/systemd/system/netmon.service.d",
          "/etc/systemd/system/multi-user.target.wants/netmon.service")
_UNITS = (AGENT_UNIT, "netcore.service", "netweb.service", MONITOR_UNIT)


@dataclass(frozen=True)
class RelayMonitorPreview:
    server_ref: str
    node_id: str
    revision: int
    architecture: str
    agent_version: str
    agent_sha256: str
    realm_units: tuple[str, ...]
    https_status: str


def _refuse(message: str) -> ResourceReconcileError:
    return ResourceReconcileError(message, category="user")


def reviewed_relay_topology(
    cluster: ClusterConfig, client: ControlClient, server_ref: str,
) -> tuple[str, int, tuple[str, ...]]:
    """Require the local fleet and service to agree on a completed, currently idle generation."""
    intent = cluster.topology_intent
    node_id = monitor_node_id(server_ref)
    if intent is None or relay_monitor_candidates(intent.model_dump(mode="json")).get(node_id) != server_ref:
        raise _refuse("The selected server is not a standalone relay in the local topology.")
    if (
        not cluster.fleet_id or not cluster.active_generation or not cluster.active_plan_hash
        or cluster.pending_generation
    ):
        raise _refuse("An applied fleet with no pending generation is required.")
    fence = client.fence()
    record = fence.record
    if (
        fence.fleet_id != cluster.fleet_id or record is None or record.fleet_id != cluster.fleet_id
        or record.generation != cluster.active_generation or record.plan_hash != cluster.active_plan_hash
        or record.revision is None or record.lease_holder
    ):
        raise _refuse("The control service's idle applied generation does not match local state.")
    revision = client.revision(record.revision)
    if (
        revision is None or revision.status != "applied" or revision.plan_hash != record.plan_hash
        or relay_monitor_candidates(revision.intent).get(node_id) != server_ref
    ):
        raise _refuse("The relay is not authorized by the applied control-service revision.")
    units = tuple(sorted({
        realm_service_name(binding.logical_id) + ".service"
        for binding in cluster.managed_bindings.values()
        if binding.active and binding.generation == cluster.active_generation
        and binding.server_ref == server_ref and binding.resource_kind == "realm_hop"
    }))
    if not units:
        raise _refuse("No active reviewed Realm hop binding was found for this relay.")
    return node_id, record.revision, units


def reviewed_relay(cluster: ClusterConfig, client: ControlClient, server_ref: str) -> tuple[str, int, tuple[str, ...]]:
    """First enrollment additionally requires the identity to be absent."""
    review = reviewed_relay_topology(cluster, client, server_ref)
    if client.node(review[0]) is not None:
        raise _refuse("A monitor identity already exists; inspect it rather than enrolling again.")
    return review


def relay_https_origin(service_url: str) -> str:
    """Extract the TLS origin without disclosing the service's private path."""
    try:
        url = urlsplit(service_url)
        # Accessing port also rejects malformed or out-of-range explicit ports.
        port = url.port
        if (
            url.scheme != "https" or not url.hostname or url.username is not None
            or url.password is not None or url.query or url.fragment or port == 0
            or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in service_url)
        ):
            raise ValueError
    except ValueError:
        raise _refuse("The saved control service does not have a valid HTTPS origin.") from None
    return urlunsplit((url.scheme, url.netloc, "/", "", ""))


def preview_relay_monitor(
    cluster: ClusterConfig, client: ControlClient, conn: ServerConnection, server_ref: str,
) -> RelayMonitorPreview:
    node_id, revision, units = reviewed_relay(cluster, client, server_ref)
    # The saved agent service URL may include Meridian's private routing prefix.
    # This check proves TLS to the origin only: never put that prefix in a remote
    # shell command, diagnostics, or the preflight output.
    origin = relay_https_origin(cluster.panel.url)
    # Test for links as well as existing files; dangling symlinks are conflicting evidence.
    paths = " ".join(shlex.quote(path) for path in _PATHS)
    result = conn.run(
        f'for path in {paths}; do if test -e "$path" || test -L "$path"; then printf "%s\\n" "$path"; fi; done',
        timeout=15,
    )
    if result.returncode != 0:
        raise _refuse("Could not inspect relay agent paths.")
    if result.stdout.strip():
        raise _refuse("Existing agent artifacts found on Relay; no replacement was authorized.")
    for unit in _UNITS:
        state = conn.run(f"systemctl show --property=LoadState --value {shlex.quote(unit)}", timeout=15)
        if state.returncode not in (0, 1) or state.stdout.strip() != "not-found":
            raise _refuse(f"Could not prove {unit} is absent; inspect before installing.")
    for unit in units:
        state = conn.run(f"systemctl is-active {shlex.quote(unit)}", timeout=15)
        if state.returncode != 0 or state.stdout.strip() != "active":
            raise _refuse(f"Reviewed Realm hop {unit} is not confirmed active.")
    arch = conn.run("uname -m", timeout=15)
    if arch.returncode != 0:
        raise _refuse("Could not read the relay architecture.")
    architecture = arch.stdout.strip()
    binary = agent_binary(architecture)
    # Any HTTP response proves a TLS connection, not permission to enroll.
    status = conn.run(
        "curl --silent --show-error --noproxy '*' --proto '=https' --connect-timeout 10 "
        "--max-time 20 --output /dev/null --write-out '%{http_code}' -- "
        + shlex.quote(origin),
        timeout=25,
    )
    code = status.stdout.strip()
    if (
        status.returncode != 0 or len(code) != 3 or not code.isascii() or not code.isdigit()
        or not 100 <= int(code) <= 599
    ):
        raise _refuse("Relay cannot establish verified HTTPS to the control origin.")
    # Refuse a generation change during SSH observation.
    if reviewed_relay(cluster, client, server_ref) != (node_id, revision, units):
        raise _refuse("The reviewed relay changed during preflight.")
    return RelayMonitorPreview(server_ref, node_id, revision, architecture, binary.version, binary.sha256, units, code)
