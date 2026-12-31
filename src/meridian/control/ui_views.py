"""Read-only views the web UI needs beyond the admin API: servers, people, and share links.

The deployer's fleet file stays the authority on topology; the service knows it
only through the secret-free intent of the last applied revision, which names each
node's role. People and their names come from the service. Nothing here changes state.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

import segno

from meridian.control.service import ControlService
from meridian.control.host_monitors import relay_monitor_candidates
from meridian.control.ui_models import FleetView, HostMonitorView, PhysicalServerView, ServerView, ShareView
from meridian.core.attention import AttentionThresholds, derive_server_attention
from meridian.core.telegram_web_proxy import TelegramWebProxySummary

_QR_DARK = "#1A1D2E"
_QR_LIGHT = "#FFFFFF"


def qr_data_uri(text: str) -> str:
    """`text` as an SVG QR code in a `data:` URI (the UI's CSP allows `img-src data:`)."""
    return str(segno.make(text, error="m").svg_data_uri(scale=6, border=2, dark=_QR_DARK, light=_QR_LIGHT))


def applied_intent(service: ControlService) -> tuple[int | None, dict[str, Any]]:
    """The newest applied revision's number and intent, or (None, {}) before the first."""
    view = service.people.intent()
    return view.revision, view.intent


def physical_server_views(intent: dict[str, Any]) -> list[PhysicalServerView]:
    """Group reviewed roles once per server, ordered from entry to exit."""
    by_ref: dict[str, PhysicalServerView] = {}

    def add(
        ref: Any, name: Any, role: Literal["relay", "gateway", "exit", "control"], node_id: Any = None
    ) -> None:
        if not isinstance(ref, str) or not ref:
            return
        if ref not in by_ref:
            by_ref[ref] = PhysicalServerView(server_ref=ref, name=str(name or ref), roles=[])
        row = by_ref[ref]
        if role not in row.roles:
            row.roles.append(role)
        if isinstance(node_id, str) and node_id and node_id not in row.node_ids:
            row.node_ids.append(node_id)

    for relay in _items(intent, "transparent_relays"):
        hops = relay.get("hop_server_refs")
        if isinstance(hops, list):
            for position, ref in enumerate(hops, start=1):
                name = relay.get("id") or ref
                add(ref, name if position == 1 else f"{name} · {position}", "relay")
    for gateway in _items(intent, "routing_gateways"):
        add(gateway.get("server_ref"), gateway.get("id"), "gateway", gateway.get("id"))
    for exit_ in _items(intent, "exits"):
        add(exit_.get("server_ref"), exit_.get("name") or exit_.get("id"), "exit", exit_.get("id"))
    control = intent.get("control")
    if isinstance(control, dict):
        add(control.get("server_ref"), None, "control")
    return list(by_ref.values())


def fleet_view(service: ControlService) -> FleetView:
    number, intent = applied_intent(service)
    roles: dict[str, tuple[Literal["exit", "gateway", "node"], str, str]] = {}
    for exit_ in _items(intent, "exits"):
        roles[str(exit_.get("id", ""))] = ("exit", str(exit_.get("region") or ""), str(exit_.get("name") or ""))
    for gateway in _items(intent, "routing_gateways"):
        roles[str(gateway.get("id", ""))] = ("gateway", str(gateway.get("region") or ""), "")
    display_names = service.display_names()
    traffic = service.traffic.node_totals()
    settings = service.settings()
    web_proxies = {
        spec.exit_ref: TelegramWebProxySummary(
            hostname=spec.hostname,
            carrier=spec.carrier,
            padding_mode=spec.padding_mode,
        )
        for spec in settings.telegram_web_proxies
    }
    servers: list[ServerView] = []
    physical = physical_server_views(intent)
    candidates = relay_monitor_candidates(intent)
    monitors: dict[str, HostMonitorView] = {}
    moment = datetime.fromisoformat(service.now())
    for status in service.list_nodes():
        monitor_ref = service.host_monitors.server_ref(status.node_id)
        if monitor_ref is not None:
            if candidates.get(status.node_id) == monitor_ref:
                monitors[monitor_ref] = HostMonitorView(
                    live=status.is_live(moment),
                    last_seen_at=status.last_seen_at,
                    agent_version=status.agent_version,
                    runtime=status.runtime,
                    runtime_available=status.runtime_available(moment),
                    capacity=service.capacity.view(status.node_id),
                )
            continue
        role, region, display_name = roles.get(status.node_id, ("node", "", ""))
        applied = status.applied.revision if status.applied else None
        servers.append(
            ServerView(
                node_id=status.node_id,
                name=display_name,
                role=role,
                region=region,
                live=status.is_live(moment),
                last_seen_at=status.last_seen_at,
                agent_version=status.agent_version,
                revision=status.revision,
                applied_revision=applied,
                in_sync=status.in_sync,
                failed=list(status.failed),
                errors=list(status.errors),
                traffic_bytes=traffic.get(status.node_id, 0),
                runtime=status.runtime,
                runtime_available=status.runtime_available(moment),
                capacity=service.capacity.view(status.node_id),
                web_proxy=web_proxies.get(status.node_id),
                **status.traffic_evidence().model_dump(),
            )
        )
    usage = service.server_usage()
    return FleetView(
        server_usage=usage.servers,
        server_attention=derive_server_attention(usage.servers, AttentionThresholds(), usage.observed_at),
        profile_title=settings.profile_title,
        public_url=settings.public_url,
        display_names=display_names,
        intent_revision=number,
        servers=servers,
        physical_servers=[row.model_copy(update={"monitor": monitors.get(row.server_ref)}) for row in physical],
    )


def share_view(service: ControlService, username: str) -> ShareView:
    """Every person's subscription is also their connection page, including console invitees."""
    connection_view = service.user_connections(username)
    subscription = connection_view.subscription_url
    return ShareView(
        username=username,
        subscription_url=subscription,
        page_url=subscription,
        qr_svg=qr_data_uri(subscription) if subscription else "",
        profile_title=connection_view.profile_title,
        connections=[
            connection.model_copy(update={"qr_svg": qr_data_uri(connection.uri)})
            for connection in connection_view.connections
        ],
        formats=connection_view.formats,
        telegram_proxies=[
            proxy.model_copy(update={"qr_svg": qr_data_uri(proxy.tg_url)}) for proxy in connection_view.telegram_proxies
        ],
        flow_blocks=service.user_flow_blocks(username),
    )


def _items(intent: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = intent.get(key)
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
