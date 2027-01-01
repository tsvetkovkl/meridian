"""Finish standalone Relay monitoring only after the control lease is released."""

from __future__ import annotations

from collections.abc import Mapping

from meridian.cluster import ClusterConfig
from meridian.control.client import ControlClient
from meridian.control.host_monitors import relay_monitor_candidates
from meridian.core.errors import MeridianError
from meridian.reconciler import relay_tcp
from meridian.reconciler.relay_monitor_install import install_relay_monitor
from meridian.reconciler.relay_monitor_preflight import preview_relay_monitor, reviewed_relay_topology
from meridian.reconciler.relay_monitor_upgrade import REALM_CONFIG, REALM_CONFIG_DIR, verify_allowlist
from meridian.reconciler.resources import ResourceReconcileError
from meridian.servers import ServerRegistry
from meridian.ssh import ServerConnection


def _finish_one(cluster: ClusterConfig, client: ControlClient, conn: ServerConnection,
                registry: ServerRegistry, ref: str) -> bool:
    identity = reviewed_relay_topology(cluster, client, ref)
    node, revision, units = identity
    review = relay_tcp.endpoints(cluster, conn, registry, ref, *identity)

    def recheck() -> None:
        if (reviewed_relay_topology(cluster, client, ref) != identity
                or relay_tcp.endpoints(cluster, conn, registry, ref, *identity) != review):
            raise ResourceReconcileError("Relay revision or endpoints changed. Inspect before continuing.")

    def prepare() -> None:
        recheck()
        if conn.run(f"mkdir -m 755 {REALM_CONFIG_DIR}", timeout=15).returncode:
            raise ResourceReconcileError("Could not reserve monitor configuration directory.")
        if conn.put_text(REALM_CONFIG, review.unit + "\n", mode="644", timeout=15).returncode:
            raise ResourceReconcileError("Could not stage Realm allowlist.")
        verify_allowlist(conn, units)
        relay_tcp.stage_checks(conn, review)
        recheck()

    fresh = client.node(node) is None
    if fresh:
        preview = preview_relay_monitor(cluster, client, conn, ref)
        if (preview.node_id, preview.revision, preview.realm_units) != (node, revision, units):
            raise ResourceReconcileError("Monitor preflight no longer matches the applied topology.")
        relay_tcp.require_build(preview.agent_version)
        # A dangling link, a previous allowlist or a partial install must block enrollment.
        if conn.run(f"test ! -e {REALM_CONFIG_DIR} && test ! -L {REALM_CONFIG_DIR}", timeout=15).returncode:
            raise ResourceReconcileError("Existing or inaccessible Netmon configuration. Inspect before installing.")
        recheck()
        install_relay_monitor(cluster, client, conn, preview, prepare_checks=prepare)
    relay_tcp.verify_checks(conn, client, review)
    recheck()
    return fresh


def finish_monitors(cluster: ClusterConfig, registry: ServerRegistry,
                    connections: Mapping[str, ServerConnection]) -> int:
    intent = cluster.topology_intent
    if intent is None or not intent.transparent_relays:
        return 0
    standalone = set(relay_monitor_candidates(intent.model_dump(mode="json")).values())
    refs = sorted(ref for ref in standalone if any(
        chain.gateway_ref and list(chain.hop_server_refs) == [ref] for chain in intent.transparent_relays
    ) and sum(ref in chain.hop_server_refs for chain in intent.transparent_relays) == 1)
    if not refs:
        return 0
    installed = 0
    with ControlClient(cluster.panel.url, cluster.panel.api_token) as client:
        for ref in refs:
            entry = registry.find(ref)
            if entry is None or entry.id != ref or entry.runs_here() or ref not in connections:
                raise ResourceReconcileError("Expected a reviewed remote Relay connection.")
            try:
                installed += int(_finish_one(cluster, client, connections[ref], registry, ref))
            except MeridianError as exc:
                raise ResourceReconcileError(
                    f"Topology applied. Relay monitoring incomplete on {ref}: {exc}",
                    hint="Inspect netmon.service and host identity before retrying. No topology rollback.",
                ) from exc
    return installed
