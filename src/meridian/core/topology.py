"""Topology intent contracts: roles, protocol paths, routes, access, and delivery."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from typing import Final, Literal, Self

from pydantic import Field, HttpUrl, ValidationInfo, field_validator, model_validator

from meridian.core.access_profiles import AccessProfileIntent
from meridian.core.defaults import DEFAULT_CLIENT_ROUTING, SUBSCRIPTION_UPDATE_INTERVAL_HOURS
from meridian.core.delivery_policies import ClientRoutingPolicy as ClientRoutingPolicy
from meridian.core.delivery_policies import (
    delivery_exit_refs,
)
from meridian.core.inputs import (
    NameValue,
    OptionalCountryCodeValue,
    OptionalEgressAddressValue,
    OptionalHostnameValue,
    OptionalTopologyIdValue,
    OptionalTransportPathValue,
    PortValue,
    ServerReferenceValue,
    ServerTitleValue,
    TopologyIdValue,
    access_username_for,
    is_ip,
    validate_access_username_value,
    validate_country_code_value,
    validate_domain_suffix_value,
)
from meridian.core.models import CoreModel
from meridian.core.owner_contact import OwnerContactSettings
from meridian.core.people_seeds import PeopleSeeds
from meridian.core.protocols import ProtocolKind as ProtocolKind
from meridian.core.response_rules import ResponseRuleSettings
from meridian.core.server_allowances import ServerMetadata
from meridian.core.subscription_formats import SubscriptionUpdateIntervalHours as SubscriptionUpdateIntervalHours
from meridian.core.telegram_web_proxy import TelegramWebProxyIntent

ServerCapability = Literal["panel", "exit", "relay", "routing_gateway"]
# route: through an exit or pool; direct: out of the gateway's own address; block: dropped.
TrafficRouteAction = Literal["route", "direct", "block"]
# Subscription order: the most censorship-resistant TCP path first, the UDP fallback last.
PROTOCOL_PRIORITY: Final[tuple[ProtocolKind, ...]] = ("reality", "xhttp", "wss", "hysteria2")
TlsFingerprint = Literal["chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"]
# uTLS ClientHello presented on every TCP path unless the operator picks another.
DEFAULT_TLS_FINGERPRINT: Final[TlsFingerprint] = "chrome"
# Direct-to-server TLS paths are also published with these ClientHellos, so one blocked
# fingerprint leaves another entry working. CDN and QUIC paths keep their single fingerprint.
FINGERPRINT_COPIES: Final[tuple[TlsFingerprint, ...]] = ("chrome", "firefox")
FINGERPRINT_COPY_PROTOCOLS: Final[frozenset[str]] = frozenset({"reality", "xhttp"})


def path_fingerprints(protocol: str, primary: TlsFingerprint) -> list[TlsFingerprint]:
    """The path's own fingerprint first, then each missing copy for direct TLS paths."""
    if protocol not in FINGERPRINT_COPY_PROTOCOLS:
        return [primary]
    return [primary, *(fingerprint for fingerprint in FINGERPRINT_COPIES if fingerprint != primary)]


RouteMatchKind = Literal["all", "country", "domain", "geosite", "ip", "network"]
EgressStrategy = Literal["least_ping"]
BridgeTransport = Literal["tcp", "xhttp"]
EgressOverrideMatch = Literal["domain", "geosite", "geoip"]
EgressOverrideAction = Literal["warp", "direct", "block"]
# v2fly geosite/geoip list names: "netflix", "category-ru", "geolocation-!cn", "google@cn".
_GEO_LIST_NAME = re.compile(r"[a-z0-9][a-z0-9!@._-]{0,63}")
DeliveryFormat = Literal["base64", "xray_json", "mihomo", "singbox"]


def _geo_list_name(kind: str, value: str) -> str:
    """A v2fly list name, with or without its ``geosite:``/``geoip:`` prefix."""
    name = value.strip().lower().removeprefix(f"{kind}:")
    if _GEO_LIST_NAME.fullmatch(name) is None:
        raise ValueError(f"Enter a {kind} list name such as {'netflix' if kind == 'geosite' else 'ir'}.")
    return name


def _default_delivery_formats() -> list[DeliveryFormat]:
    return ["base64", "xray_json", "mihomo", "singbox"]


ControlBackend = Literal["remnawave", "meridian"]


class ControlPlaneIntent(CoreModel):
    """One server that owns the control-plane workload."""

    server_ref: ServerReferenceValue
    public_hostname: OptionalHostnameValue = ""
    title: ServerTitleValue = "Meridian"
    # Meridian's own control service and node agent (#95); "remnawave" survives only until `meridian migrate`.
    backend: ControlBackend = Field(default="meridian", exclude_if=lambda backend: backend == "meridian")
    private_admin_only: bool = Field(default=False, exclude_if=lambda enabled: not enabled)
    disable_legacy_uuid_links: bool = Field(default=False, exclude_if=lambda enabled: not enabled)


class ProtocolPathIntent(CoreModel):
    """One protocol-specific public path backed by an exit workload."""

    id: TopologyIdValue
    protocol: ProtocolKind
    listen_port: int = Field(default=0, ge=0, le=65535)
    public_port: PortValue = 443
    reality_sni: OptionalHostnameValue = ""
    tls_sni: OptionalHostnameValue = ""
    host: OptionalHostnameValue = ""
    path: OptionalTransportPathValue = ""
    fingerprint: TlsFingerprint = DEFAULT_TLS_FINGERPRINT
    # Self-steal: reality_sni is the operator's own hostname, pointed at this exit, and
    # probes reach the exit's own nginx and certificate instead of someone else's site.
    self_steal: bool = Field(default=False, exclude_if=lambda enabled: not enabled)

    @model_validator(mode="after")
    def validate_protocol_fields(self) -> Self:
        if self.protocol == "hysteria2" and self.fingerprint != DEFAULT_TLS_FINGERPRINT:
            raise ValueError("Hysteria2 runs over QUIC; a TLS fingerprint does not apply.")
        if self.self_steal and self.protocol != "reality":
            raise ValueError("Only Reality paths can use self-steal camouflage.")
        if self.protocol == "reality":
            if not self.reality_sni:
                raise ValueError("Reality paths require a camouflage SNI.")
            if self.self_steal and is_ip(self.reality_sni):
                raise ValueError("Self-steal needs a domain name pointed at the server, not an IP address.")
            if self.tls_sni or self.host or self.path:
                raise ValueError("Reality camouflage SNI is separate from TLS Host and path fields.")
            return self
        if self.reality_sni:
            raise ValueError(f"{self.protocol} paths cannot use a Reality camouflage SNI.")
        if self.protocol in {"xhttp", "wss"}:
            if not self.tls_sni or not self.host or not self.path:
                raise ValueError(f"{self.protocol.upper()} paths require certificate SNI, Host, and path.")
            return self
        if not self.tls_sni:
            raise ValueError("Hysteria2 paths require a certificate SNI.")
        if self.host or self.path:
            raise ValueError("Hysteria2 paths do not use HTTP Host or path fields.")
        return self


class EgressOverrideIntent(CoreModel):
    """Send matching destinations through WARP, directly, or nowhere, ahead of the exit's default egress."""

    id: TopologyIdValue
    match: EgressOverrideMatch
    values: list[str] = Field(min_length=1)
    action: EgressOverrideAction

    @field_validator("values")
    @classmethod
    def validate_values(cls, values: list[str], info: ValidationInfo) -> list[str]:
        kind = info.data.get("match", "domain")
        normalized: list[str] = []
        for value in values:
            if kind == "domain":
                normalized.append(validate_domain_suffix_value(value))
            else:
                normalized.append(_geo_list_name(kind, value))
        if len(normalized) != len(set(normalized)):
            raise ValueError(f"{kind} override values must be unique.")
        return normalized


class ExitIntent(CoreModel):
    """One independent Xray exit workload and its public protocol paths."""

    id: TopologyIdValue
    name: NameValue = Field(default="", exclude_if=lambda value: not value)
    server_ref: ServerReferenceValue
    region: OptionalCountryCodeValue = ""
    paths: list[ProtocolPathIntent] = Field(min_length=1)
    warp: bool = False
    geo_block: bool = False  # refuse Russian destinations (geosite:category-ru, geoip:ru)
    block_bittorrent: bool = Field(default=False, exclude_if=lambda value: not value)
    egress_address: OptionalEgressAddressValue = Field(default="", exclude_if=lambda value: not value)
    egress_overrides: list[EgressOverrideIntent] = Field(default_factory=list)
    telegram_web_proxy: TelegramWebProxyIntent | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
    )

    @property
    def display_name(self) -> str:
        """Human-facing name for this exit; falls back to its immutable topology ID."""
        return self.name or self.id

    @property
    def needs_warp(self) -> bool:
        """WARP runs on this exit when it is the default egress or any override uses it."""
        return self.warp or any(override.action == "warp" for override in self.egress_overrides)

    @model_validator(mode="after")
    def validate_paths(self) -> Self:
        override_ids = [override.id for override in self.egress_overrides]
        if len(override_ids) != len(set(override_ids)):
            raise ValueError(f"Exit {self.id} lists an egress override ID more than once.")
        path_ids = [path.id for path in self.paths]
        if len(path_ids) != len(set(path_ids)):
            raise ValueError(f"Exit {self.id} lists a protocol path ID more than once.")
        protocols = [path.protocol for path in self.paths]
        if len(protocols) != len(set(protocols)):
            raise ValueError(f"Exit {self.id} lists a protocol more than once.")
        if "reality" not in protocols:
            raise ValueError(f"Exit {self.id} must keep a Reality path.")
        return self


class TransparentRelayIntent(CoreModel):
    """A client-first Realm hop list whose first server is the advertised endpoint."""

    id: TopologyIdValue
    hop_server_refs: list[ServerReferenceValue] = Field(min_length=1)
    exit_ref: TopologyIdValue
    gateway_ref: OptionalTopologyIdValue = Field(default="", exclude_if=lambda value: not value)
    protocol_path_ref: TopologyIdValue
    listen_port: PortValue = 443
    reality_sni: OptionalHostnameValue = ""

    @field_validator("hop_server_refs")
    @classmethod
    def reject_duplicate_hops(cls, hops: list[str]) -> list[str]:
        if len(hops) != len(set(hops)):
            raise ValueError("A transparent relay chain cannot visit the same server twice.")
        return hops


class RoutingGatewayIntent(CoreModel):
    """A smart entry workload using a reviewed Reality path as its public blueprint."""

    id: TopologyIdValue
    server_ref: ServerReferenceValue
    bridge_path_ref: TopologyIdValue
    relay_only: bool = Field(default=False, exclude_if=lambda enabled: not enabled)
    reality_xhttp: bool = Field(default=False, exclude_if=lambda enabled: not enabled)
    reality_xhttp_path: OptionalTransportPathValue = Field(default="", exclude_if=lambda value: not value)
    bridge_transport: BridgeTransport = Field(default="tcp", exclude_if=lambda value: value == "tcp")

    @model_validator(mode="after")
    def validate_entry_transport(self) -> Self:
        if self.bridge_transport == "xhttp" and not self.relay_only:
            raise ValueError("XHTTP bridge transport requires a relay-only routing gateway.")
        if self.reality_xhttp and not self.relay_only:
            raise ValueError("XHTTP over Reality requires a relay-only routing gateway.")
        if self.reality_xhttp != bool(self.reality_xhttp_path):
            raise ValueError("The XHTTP over Reality setting requires a transport path only when enabled.")
        return self


class EgressPoolIntent(CoreModel):
    """An ordered set of exits used for server-side failover."""

    id: TopologyIdValue
    exit_refs: list[TopologyIdValue] = Field(min_length=1)
    strategy: EgressStrategy = "least_ping"
    fail_closed: bool = True
    probe_url: HttpUrl = HttpUrl("https://www.apple.com/library/test/success.html")

    @model_validator(mode="after")
    def validate_pool(self) -> Self:
        if len(self.exit_refs) != len(set(self.exit_refs)):
            raise ValueError(f"Egress pool {self.id} lists an exit more than once.")
        if not self.fail_closed:
            raise ValueError("Meridian egress pools must fail closed when every exit is down.")
        return self


class OrderedRouteIntent(CoreModel):
    """One explicit first-match routing rule."""

    id: TopologyIdValue
    priority: int = Field(ge=0)
    match: RouteMatchKind = "all"
    match_values: list[str] = Field(default_factory=list)
    action: TrafficRouteAction = "route"
    target_ref: OptionalTopologyIdValue = ""
    source_gateway_ref: OptionalTopologyIdValue = ""
    enabled: bool = True

    @field_validator("match_values")
    @classmethod
    def validate_match_values(cls, values: list[str], info: ValidationInfo) -> list[str]:
        kind = info.data.get("match", "all")
        if kind == "all":
            if values:
                raise ValueError("Catch-all routes cannot include match values.")
            return values
        if not values:
            raise ValueError(f"{kind} routes require at least one match value.")
        normalized: list[str] = []
        for value in values:
            if kind == "country":
                normalized.append(validate_country_code_value(value))
            elif kind == "domain":
                normalized.append(validate_domain_suffix_value(value))
            elif kind == "geosite":
                normalized.append(_geo_list_name(kind, value))
            elif kind == "ip":
                try:
                    normalized.append(str(ipaddress.ip_network(value, strict=False)))
                except ValueError as exc:
                    raise ValueError(f"Enter a valid IP network instead of {value!r}.") from exc
            elif kind == "network":
                network = value.strip().lower()
                if network not in {"tcp", "udp"}:
                    raise ValueError("Network route values must be tcp or udp.")
                normalized.append(network)
        if len(normalized) != len(set(normalized)):
            raise ValueError(f"{kind} route values must be unique.")
        return normalized

    @model_validator(mode="after")
    def validate_action(self) -> Self:
        if self.action == "route" and not self.target_ref:
            raise ValueError("Routing rules require an exit or egress-pool target.")
        if self.action == "block" and self.target_ref:
            raise ValueError("Blocked routes cannot have an egress target.")
        if self.action == "direct" and self.target_ref:
            raise ValueError("Direct routes leave from the routing gateway itself and cannot name an exit or pool.")
        return self


class AccessIntent(CoreModel):
    """Legacy squad label; people are owned by the control service."""

    squad_name: ServerTitleValue = "Meridian Access"


def assign_access_usernames(
    names: Sequence[str], *, known: PeopleSeeds | None = None, reserved: Iterable[str] = ()
) -> list[str]:
    """Panel usernames for typed names, in order.

    A name *known* already has keeps its username, a name Remnawave accepts claims
    itself next, and the rest are transliterated around those and *reserved*.
    """
    users: list[str | None] = []
    for name in names:
        found = known.find_user(name) if known is not None else None
        users.append(found if found is not None and found not in users else None)
    for index, name in enumerate(names):
        claimed = {user.lower() for user in users if user is not None}
        if users[index] is None and _accepted_username(name) and name.lower() not in claimed:
            users[index] = name
    for index, name in enumerate(names):
        if users[index] is None:
            users[index] = access_username_for(name, taken=[*reserved, *(user for user in users if user)])
    return [user for user in users if user is not None]


def _accepted_username(name: str) -> bool:
    try:
        validate_access_username_value(name)
    except ValueError:
        return False
    return True


class DeliveryIntent(OwnerContactSettings, ResponseRuleSettings):
    """Canonical Remnawave subscription presentation settings."""

    profile_title: ServerTitleValue = "Meridian"
    template_name: TopologyIdValue = "meridian"
    formats: list[DeliveryFormat] = Field(default_factory=_default_delivery_formats, min_length=1)
    update_interval_hours: SubscriptionUpdateIntervalHours = Field(
        default=SUBSCRIPTION_UPDATE_INTERVAL_HOURS,
        exclude_if=lambda value: value == SUBSCRIPTION_UPDATE_INTERVAL_HOURS,
    )
    client_routing: ClientRoutingPolicy = Field(
        default=DEFAULT_CLIENT_ROUTING,
        exclude_if=lambda value: value == DEFAULT_CLIENT_ROUTING,
        description="Client routing: ru-split bypasses Russian destinations; full tunnels them. "
        "Both keep private/LAN ranges direct. Only ru-split bypasses detected BitTorrent peers in Xray JSON.",
    )

    @field_validator("formats")
    @classmethod
    def reject_duplicate_formats(cls, formats: list[DeliveryFormat]) -> list[DeliveryFormat]:
        if len(formats) != len(set(formats)):
            raise ValueError("List each delivery format once.")
        return formats


class PeerMtuIntent(CoreModel):
    """Reviewed, directional IPv4 peer-route MTU request."""

    source_server_ref: ServerReferenceValue
    peer_server_ref: ServerReferenceValue
    mtu: int = Field(ge=1280, le=1500)
    review_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def distinct_peers(self) -> Self:
        if self.source_server_ref == self.peer_server_ref:
            raise ValueError("Peer MTU requires distinct servers.")
        return self


class SetupIntent(CoreModel):
    """Complete user intent consumed by the pure topology compiler."""

    control: ControlPlaneIntent
    exits: list[ExitIntent] = Field(min_length=1)
    transparent_relays: list[TransparentRelayIntent] = Field(default_factory=list)
    routing_gateways: list[RoutingGatewayIntent] = Field(default_factory=list)
    egress_pools: list[EgressPoolIntent] = Field(default_factory=list)
    routes: list[OrderedRouteIntent] = Field(default_factory=list)
    default_egress_ref: TopologyIdValue
    access: AccessIntent
    access_profiles: list[AccessProfileIntent] = Field(
        default_factory=list, max_length=64, exclude_if=lambda profiles: not profiles
    )
    peer_mtu: list[PeerMtuIntent] = Field(default_factory=list, max_length=64, exclude_if=lambda value: not value)
    delivery: DeliveryIntent = Field(default_factory=DeliveryIntent)
    harden: bool = True  # SSH key-only auth + fail2ban; off when other services share the servers
    # Pass each client's real address to Xray and the panel (PROXY protocol, X-Forwarded-For).
    # Off by default: Remnawave then never stores where users connect from.
    forward_client_ips: bool = False
    server_metadata: dict[ServerReferenceValue, ServerMetadata] = Field(
        default_factory=dict, exclude_if=lambda metadata: not metadata
    )

    def declared_server_refs(self) -> list[str]:
        """Servers holding reviewed roles, in document order, once each."""
        return list(
            dict.fromkeys(
                [
                    self.control.server_ref,
                    *(exit_.server_ref for exit_ in self.exits),
                    *(server_ref for relay in self.transparent_relays for server_ref in relay.hop_server_refs),
                    *(gateway.server_ref for gateway in self.routing_gateways),
                ]
            )
        )

    def display_server_refs(self) -> list[str]:
        """Physical servers in client-first role order, without changing intent order."""
        return list(dict.fromkeys([
            *(ref for relay in self.transparent_relays for ref in relay.hop_server_refs),
            *(gateway.server_ref for gateway in self.routing_gateways),
            *(exit_.server_ref for exit_ in self.exits),
            self.control.server_ref,
        ]))

    def relay_destination(
        self, relay: TransparentRelayIntent
    ) -> tuple[ExitIntent | RoutingGatewayIntent, ProtocolPathIntent]:
        """Resolve the terminal workload and public protocol path for one relay."""
        relay_exit = next((exit_ for exit_ in self.exits if exit_.id == relay.exit_ref), None)
        if relay_exit is None:
            raise ValueError(f"Relay {relay.id} references unknown exit {relay.exit_ref!r}.")
        relay_path = next((path for path in relay_exit.paths if path.id == relay.protocol_path_ref), None)
        if relay_path is None:
            raise ValueError(
                f"Relay {relay.id} references unknown path {relay.protocol_path_ref!r} on exit {relay.exit_ref}."
            )
        if relay.gateway_ref:
            gateway = next((item for item in self.routing_gateways if item.id == relay.gateway_ref), None)
            if gateway is None:
                raise ValueError(f"Relay {relay.id} references unknown routing gateway {relay.gateway_ref!r}.")
            if gateway.bridge_path_ref != relay_path.id or relay_path.protocol != "reality":
                raise ValueError(f"Relay {relay.id} must use its routing gateway's Reality path blueprint.")
            if relay.reality_sni:
                raise ValueError(f"Relay {relay.id} must inherit its routing gateway's Reality SNI.")
            return gateway, relay_path
        return relay_exit, relay_path

    def gateway_routes(self, gateway_ref: str) -> list[OrderedRouteIntent]:
        """The enabled rules one routing gateway applies, in first-match order."""
        return sorted(
            (route for route in self.routes if route.enabled and route.source_gateway_ref in {"", gateway_ref}),
            key=lambda route: (route.priority, route.id),
        )

    def exits_in_delivery_order(self) -> list[ExitIntent]:
        """Exits as clients see them: the control server's first, then the rest by ID."""
        return sorted(self.exits, key=lambda item: (item.server_ref != self.control.server_ref, item.id))

    def validate_peer_mtu(self) -> None:
        if not self.peer_mtu:
            return
        if self.control.backend != "meridian" or not self.harden:
            raise ValueError("Peer MTU requires a hardened Meridian fleet.")
        refs = set(self.declared_server_refs())
        pairs: set[tuple[str, str]] = set()
        for route in self.peer_mtu:
            pair = (route.source_server_ref, route.peer_server_ref)
            if pair[0] == pair[1] or not set(pair) <= refs:
                raise ValueError("Peer MTU must name two distinct declared servers.")
            if pair in pairs:
                raise ValueError("Duplicate directional peer MTU route.")
            pairs.add(pair)

    @model_validator(mode="after")
    def validate_references(self) -> Self:
        self.validate_peer_mtu()
        if self.control.private_admin_only and (self.control.backend != "meridian" or not self.harden):
            raise ValueError("Private administration requires a hardened Meridian control server.")
        if self.control.disable_legacy_uuid_links and self.control.backend != "meridian":
            raise ValueError("Disabling legacy UUID links requires a Meridian control server.")
        profile_ids = [profile.id for profile in self.access_profiles]
        if len(profile_ids) != len(set(profile_ids)):
            raise ValueError("Access profile names must be unique.")
        unknown_profiles = sorted(self.delivery.profile_policies.keys() - {"default", *profile_ids})
        if unknown_profiles:
            raise ValueError("Delivery defaults name unknown access profiles: " + ", ".join(unknown_profiles) + ".")
        unknown_exits = sorted(delivery_exit_refs(self.delivery) - {exit_.id for exit_ in self.exits})
        if unknown_exits:
            raise ValueError("Delivery rules name unknown exits: " + ", ".join(unknown_exits) + ".")
        unknown_servers = sorted(self.server_metadata.keys() - set(self.declared_server_refs()))
        if unknown_servers:
            raise ValueError("Server metadata refers to undeclared servers: " + ", ".join(unknown_servers) + ".")
        resources = [
            *[exit_.id for exit_ in self.exits],
            *[relay.id for relay in self.transparent_relays],
            *[gateway.id for gateway in self.routing_gateways],
            *[pool.id for pool in self.egress_pools],
            *[route.id for route in self.routes],
        ]
        if len(resources) != len(set(resources)):
            raise ValueError("Topology resource IDs must be globally unique.")
        named_exits: dict[str, str] = {}
        for exit_ in self.exits:
            if not exit_.name:
                continue
            key = exit_.name.casefold()
            if key in named_exits:
                raise ValueError(f"Exit name {exit_.name!r} is used by more than one exit.")
            for other_id in resources:
                if other_id != exit_.id and other_id.casefold() == key:
                    raise ValueError(f"Exit name {exit_.name!r} conflicts with topology ID {other_id!r}.")
            named_exits[key] = exit_.id

        exits = {exit_.id: exit_ for exit_ in self.exits}
        pools = {pool.id: pool for pool in self.egress_pools}
        gateways = {gateway.id for gateway in self.routing_gateways}
        valid_targets = set(exits) | set(pools)
        if self.routes and not gateways:
            raise ValueError("Server-side routing rules require at least one routing gateway.")
        if self.default_egress_ref not in valid_targets:
            raise ValueError(f"Default egress {self.default_egress_ref!r} does not name an exit or pool.")

        for pool in self.egress_pools:
            missing = [exit_ref for exit_ref in pool.exit_refs if exit_ref not in exits]
            if missing:
                raise ValueError(f"Egress pool {pool.id} references unknown exits: {', '.join(missing)}.")

        gateway_servers = [gateway.server_ref for gateway in self.routing_gateways]
        if len(gateway_servers) != len(set(gateway_servers)):
            raise ValueError("Each routing gateway requires its own server.")
        exit_servers = {exit_.server_ref for exit_ in self.exits}
        reused_servers = sorted(exit_servers & set(gateway_servers))
        if reused_servers:
            raise ValueError(
                "A server cannot run both an exit Profile and a routing-gateway Profile: "
                + ", ".join(reused_servers)
                + "."
            )
        paths_by_id: dict[str, list[ProtocolPathIntent]] = {}
        for exit_ in self.exits:
            for path in exit_.paths:
                paths_by_id.setdefault(path.id, []).append(path)
        relay_targets = {relay.gateway_ref for relay in self.transparent_relays if relay.gateway_ref}
        for gateway in self.routing_gateways:
            if (gateway.reality_xhttp or gateway.bridge_transport == "xhttp") and self.control.backend != "meridian":
                raise ValueError("XHTTP over Reality requires the Meridian control backend.")
            if gateway.relay_only and gateway.id not in relay_targets:
                raise ValueError(f"Relay-only gateway {gateway.id} requires at least one relay targeting it.")
            if gateway.relay_only and not self.harden:
                raise ValueError(f"Relay-only gateway {gateway.id} requires server hardening.")
            matches = paths_by_id.get(gateway.bridge_path_ref, [])
            if len(matches) != 1:
                raise ValueError(f"Gateway {gateway.id} must reference one globally unique protocol path blueprint.")
            if matches[0].protocol != "reality":
                raise ValueError("Routing gateways currently require a Reality entry path.")

        for relay in self.transparent_relays:
            relay_exit, relay_path = self.relay_destination(relay)
            if relay_path.protocol == "hysteria2":
                raise ValueError("Transparent Realm chains cannot relay Hysteria2 or other UDP paths.")
            if relay.reality_sni and relay_path.protocol != "reality":
                raise ValueError("A custom relay Reality SNI can only target a Reality path.")
            if relay_exit.server_ref in relay.hop_server_refs:
                if relay.gateway_ref:
                    raise ValueError(f"Relay {relay.id} cannot include its routing gateway as a Realm hop.")
                raise ValueError(f"Relay {relay.id} cannot include its exit server as a Realm hop.")

        priorities: set[int] = set()
        for route in self.routes:
            if route.priority in priorities:
                raise ValueError(f"Route priority {route.priority} is used more than once.")
            priorities.add(route.priority)
            if route.action == "route" and route.target_ref not in valid_targets:
                raise ValueError(f"Route {route.id} references unknown egress target {route.target_ref!r}.")
            if route.source_gateway_ref and route.source_gateway_ref not in gateways:
                raise ValueError(f"Route {route.id} references unknown routing gateway {route.source_gateway_ref!r}.")
        catch_all_priorities = [route.priority for route in self.routes if route.enabled and route.match == "all"]
        if catch_all_priorities and max(route.priority for route in self.routes if route.enabled) > min(
            catch_all_priorities
        ):
            raise ValueError("Catch-all routing rules must come after every more specific rule.")

        web_proxy_hosts: set[str] = set()
        reserved_hosts = {
            host.lower()
            for host in (
                self.control.public_hostname,
                *(
                    name
                    for exit_ in self.exits
                    for path in exit_.paths
                    for name in (path.tls_sni, path.host, path.reality_sni)
                ),
            )
            if host
        }
        for exit_ in self.exits:
            web_proxy = exit_.telegram_web_proxy
            if web_proxy is None:
                continue
            hostname = web_proxy.hostname.lower()
            if hostname in reserved_hosts:
                raise ValueError(
                    f"Exit {exit_.id} Telegram WEB proxy hostname {hostname!r} must be dedicated "
                    "and cannot match the panel, VPN domain, or Reality SNI."
                )
            if hostname in web_proxy_hosts:
                raise ValueError(f"Telegram WEB proxy hostname {hostname!r} is used by more than one exit.")
            web_proxy_hosts.add(hostname)
        return self


class TopologyServerShelfItem(CoreModel):
    """Beginner-facing saved-server card for topology assignment."""

    server_ref: ServerReferenceValue
    title: str
    host: str
    ssh_user: str = "root"
    ssh_port: int = 22
    validation_state: Literal["unknown", "validated", "key_ready", "failed"] = "unknown"
    capabilities: list[ServerCapability] = Field(default_factory=list)
    region: OptionalCountryCodeValue = ""
    last_checked_at: str = ""
