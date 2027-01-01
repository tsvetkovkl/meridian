"""Monitoring for one reviewed Realm to gateway hop. No Realm mutations."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from dataclasses import dataclass, field, replace

from meridian.cluster import ClusterConfig
from meridian.control.client import ControlClient
from meridian.reconciler import relay_monitor_upgrade as admission
from meridian.reconciler.relay_monitor_upgrade_apply import _done, _require_digest, _unit_unchanged
from meridian.reconciler.resources import ResourceReconcileError, UnknownResourceOutcome
from meridian.reconciler.server_render import realm_config_path, realm_service_name
from meridian.servers import ServerRegistry
from meridian.ssh import ServerConnection

SECRET = "/etc/netmon/relay-tcp"
DIRECTORY = "/etc/systemd/system/netmon.service.d"
DROP = DIRECTORY + "/40-relay-tcp.conf"
BODY = f"[Service]\nLoadCredential=relay-tcp:{SECRET}\n"


@dataclass(frozen=True)
class Review:
    server_ref: str
    node_id: str
    revision: int
    unit: str
    target_ref: str
    listen_port: int
    target_port: int
    version: str
    digest: str
    credential: str = field(repr=False)


def parse_hop(config: str, host: str, listen: int) -> tuple[str, str, int]:
    """Accept only the literal numeric endpoints of our TCP-only Realm renderer."""
    match = re.fullmatch(
        r'\[network\]\nno_tcp = false\nuse_udp = false\n\n\[\[endpoints\]\]\n'
        r'listen = "(0\.0\.0\.0|\[::\]):([0-9]+)"\nremote = "(\[[0-9a-fA-F:]+\]|[0-9.]+):([0-9]+)"',
        config.strip(),
    )
    if not match or match[2] != str(listen):
        raise ResourceReconcileError("Unexpected Realm configuration or listener.")
    try:
        addr = ipaddress.ip_address(match[3].strip("[]"))
        expected = ipaddress.ip_address(host)
    except ValueError:
        raise ResourceReconcileError("A numeric gateway address is required.") from None
    port = int(match[4]) if len(match[4]) <= 5 else 0
    if addr != expected or addr.is_loopback or addr.is_multicast or addr.is_unspecified or not 1 <= port <= 65535:
        raise ResourceReconcileError("Realm upstream does not match the saved gateway.")
    local = "127.0.0.1" if match[1] == "0.0.0.0" else "[::1]"
    return f"{local}:{listen}", f"{match[3]}:{port}", port


def preview(cluster: ClusterConfig, client: ControlClient, conn: ServerConnection,
            registry: ServerRegistry, ref: str) -> Review:
    node, revision, units = admission.reviewed_relay_topology(cluster, client, ref)
    review = endpoints(cluster, conn, registry, ref, node, revision, units)
    status = admission._status(client, node)
    version = status.agent_version or ""
    require_build(version)
    _unit_unchanged(conn)
    admission.verify_allowlist(conn, units)
    admission._realm_evidence(conn, units)
    pid = admission._pid(conn)
    admission._root_file(conn, admission.MONITOR_BINARY, "755")
    digest = admission._digest(conn, admission.MONITOR_BINARY)
    _require_digest(conn, f"/proc/{pid}/exe", digest)
    admission._self_check(conn, admission.MONITOR_BINARY, node, version)
    admission._read(conn, f"test ! -e {SECRET} && test ! -L {SECRET} && "
                    f"test ! -e {DIRECTORY} && test ! -L {DIRECTORY}", "absent TCP probe artifacts")
    return replace(review, version=version, digest=digest)


def endpoints(cluster: ClusterConfig, conn: ServerConnection, registry: ServerRegistry,
              ref: str, node: str, revision: int, units: tuple[str, ...]) -> Review:
    intent = cluster.topology_intent
    if intent is None or len(units) != 1:
        raise ResourceReconcileError("Expected one reviewed Realm binding.")
    chains = [r for r in intent.transparent_relays if list(r.hop_server_refs) == [ref] and r.gateway_ref]
    if len(chains) != 1:
        raise ResourceReconcileError("Expected one direct Relay to Gateway hop.")
    chain = chains[0]
    logical = f"realm:{chain.id}:0"
    if units[0] != realm_service_name(logical) + ".service":
        raise ResourceReconcileError("Realm binding differs from the selected chain.")
    target, _ = intent.relay_destination(chain)
    gateway = registry.find(target.server_ref)
    if gateway is None or gateway.id != target.server_ref:
        raise ResourceReconcileError("Gateway profile unavailable.")
    path = realm_config_path(logical)
    admission._root_file(conn, path, "600")
    config = admission._read(conn, f"cat {path}", "Realm endpoints", sensitive=True)
    local, remote, port = parse_hop(config, gateway.host, chain.listen_port)
    return Review(ref, node, revision, units[0], target.server_ref, chain.listen_port,
                  port, "", "", f"{units[0]} {local} {remote}\n")


def stage_checks(conn: ServerConnection, review: Review) -> None:
    _done(conn.run(f"mkdir -m 755 {DIRECTORY}"), "reserve monitor drop-in")
    _done(conn.put_text(SECRET, review.credential, mode="600", sensitive=True), "write TCP credential")
    admission._root_file(conn, SECRET, "600")
    _require_digest(conn, SECRET, hashlib.sha256(review.credential.encode()).hexdigest())
    _done(conn.put_text(DROP, BODY, mode="644"), "write monitor drop-in")
    admission._root_file(conn, DROP, "644")
    _require_digest(conn, DROP, hashlib.sha256(BODY.encode()).hexdigest())


def enable(cluster: ClusterConfig, client: ControlClient, conn: ServerConnection,
           registry: ServerRegistry, review: Review) -> dict[str, str]:
    if preview(cluster, client, conn, registry, review.server_ref) != review:
        raise ResourceReconcileError("Review changed. No files written.")
    stage_checks(conn, review)
    if admission.reviewed_relay_topology(cluster, client, review.server_ref) != (
        review.node_id, review.revision, (review.unit,),
    ):
        raise ResourceReconcileError("Topology changed during staging. Inspect before reloading.")
    _done(conn.run("systemctl daemon-reload"), "reload systemd")
    properties = admission._read(
        conn, "systemctl show -p DropInPaths --value netmon.service", "only reviewed drop-in",
    )
    if properties != DROP:
        raise ResourceReconcileError("Unexpected drop-ins. Inspect before restarting.")
    _require_digest(conn, admission.MONITOR_BINARY, review.digest)
    unit_hash = hashlib.sha256(admission.render_monitor_unit().encode()).hexdigest()
    _require_digest(conn, admission.MONITOR_UNIT_PATH, unit_hash)
    before = admission._status(client, review.node_id)
    if before.runtime is None:
        raise ResourceReconcileError("Monitor telemetry unavailable before restart.")
    baseline = before.runtime.observed_at
    restart = conn.run("systemctl restart netmon.service", timeout=60)
    if restart.returncode not in (0, 124, 255):
        _require_digest(conn, DROP, hashlib.sha256(BODY.encode()).hexdigest())
        _require_digest(conn, SECRET, hashlib.sha256(review.credential.encode()).hexdigest())
        _done(conn.run(
            f"rm -- {DROP} && rmdir {DIRECTORY} && rm -- {SECRET} && systemctl daemon-reload",
        ), "remove failed TCP configuration")
        _unit_unchanged(conn)
        _done(conn.run("systemctl restart netmon.service", timeout=60), "restart original monitor")
        raise ResourceReconcileError("TCP startup failed. Original unit restarted; verify telemetry.")
    _done(restart, "restart monitor with credential")
    for _ in range(60):
        status = client.node(review.node_id)
        if (admission._is_host_report(status, review.node_id) and status is not None
                and status.runtime is not None and status.runtime.observed_at != baseline
                and status.agent_version == review.version):
            names = ("realm-processes", "relay-listener", "relay-upstream")
            checks = [item for item in status.runtime.health.checks if item.name in names]
            result = {item.name: item.status for item in checks}
            if len(checks) == len(result) == len(names):
                return result
        time.sleep(2)
    raise UnknownResourceOutcome("TCP checks not confirmed. Inspect netmon.service before retrying.")


def verify_checks(conn: ServerConnection, client: ControlClient, review: Review) -> None:
    """Read-only verification, including the loaded drop-in and the running executable."""
    units = (review.unit,)
    admission.verify_allowlist(conn, units)
    for path, mode, body in (
        (admission.MONITOR_UNIT_PATH, "644", admission.render_monitor_unit()),
        (DROP, "644", BODY),
        (SECRET, "600", review.credential),
    ):
        admission._root_file(conn, path, mode)
        _require_digest(conn, path, hashlib.sha256(body.encode()).hexdigest())
    pid = admission._pid(conn, drop_in=DROP)
    admission._root_file(conn, admission.MONITOR_BINARY, "755")
    _require_digest(conn, f"/proc/{pid}/exe", admission._digest(conn, admission.MONITOR_BINARY))
    admission._realm_evidence(conn, units)
    status = admission._status(client, review.node_id)
    version = status.agent_version or ""
    require_build(version)
    admission._self_check(conn, admission.MONITOR_BINARY, review.node_id, version)
    names = {"realm-processes", "relay-listener", "relay-upstream"}
    if status.runtime is None:
        raise ResourceReconcileError("Missing monitor runtime.")
    checks = [item for item in status.runtime.health.checks if item.name in names]
    if len(checks) != len(names) or {item.name for item in checks if item.status == "pass"} != names:
        raise ResourceReconcileError("Relay monitoring requires passing Realm, listener and upstream evidence.")


def require_build(version: str) -> None:
    if admission._version(version) < (0, 2, 22):
        raise ResourceReconcileError("Upgrade Netmon to 0.2.22 first.")
