"""Resumable setup draft contracts."""

from __future__ import annotations

from typing import Any, Literal, Self

from pydantic import Field, field_validator, model_validator

from meridian.core.access_profiles import DEFAULT_ACCESS_PROFILE, AccessProfileIntent
from meridian.core.delivery_policies import DeliveryPolicyResolutionError, resolve_delivery_policy
from meridian.core.inputs import (
    NameValue,
    OptionalCountryCodeValue,
    OptionalEgressAddressValue,
    OptionalHostnameValue,
    OptionalTopologyIdValue,
    OptionalTransportPathValue,
    PortValue,
    ServerReferenceValue,
    TopologyIdValue,
)
from meridian.core.models import CoreModel
from meridian.core.people_creation import UserCreate
from meridian.core.people_seeds import PeopleSeeds
from meridian.core.server_allowances import ServerMetadata
from meridian.core.telegram_web_proxy import TelegramWebProxyIntent
from meridian.core.topology import (
    AccessIntent,
    BridgeTransport,
    ControlPlaneIntent,
    DeliveryIntent,
    EgressOverrideIntent,
    EgressPoolIntent,
    ExitIntent,
    OrderedRouteIntent,
    PeerMtuIntent,
    ProtocolPathIntent,
    RoutingGatewayIntent,
    SetupIntent,
    TransparentRelayIntent,
)

SetupSchema = Literal["meridian.setup/v1"]
SetupStage = Literal["servers", "roles", "paths", "routing", "access", "review", "apply", "verify", "handoff"]
SETUP_STAGE_ORDER: tuple[SetupStage, ...] = (
    "servers",
    "roles",
    "paths",
    "routing",
    "access",
    "review",
    "apply",
    "verify",
    "handoff",
)


class SetupExitRole(CoreModel):
    """One saved server assigned an exit workload ID."""

    id: TopologyIdValue
    name: NameValue = Field(default="", exclude_if=lambda value: not value)
    server_ref: ServerReferenceValue
    region: OptionalCountryCodeValue = ""
    warp: bool = False
    geo_block: bool = False
    block_bittorrent: bool = Field(default=False, exclude_if=lambda value: not value)
    egress_address: OptionalEgressAddressValue = Field(default="", exclude_if=lambda value: not value)
    egress_overrides: list[EgressOverrideIntent] = Field(default_factory=list)


class SetupRelayRole(CoreModel):
    """One ordered set of saved servers assigned a transparent relay path."""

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
            raise ValueError("A relay chain cannot visit the same saved server twice.")
        return hops


class SetupGatewayRole(CoreModel):
    """One saved server assigned an Xray routing-gateway workload."""

    id: TopologyIdValue
    server_ref: ServerReferenceValue
    bridge_path_ref: TopologyIdValue
    relay_only: bool = Field(default=False, exclude_if=lambda enabled: not enabled)
    reality_xhttp: bool = Field(default=False, exclude_if=lambda enabled: not enabled)
    reality_xhttp_path: OptionalTransportPathValue = Field(default="", exclude_if=lambda value: not value)
    bridge_transport: BridgeTransport = Field(default="tcp", exclude_if=lambda value: value == "tcp")

    @model_validator(mode="after")
    def validate_entry_transport(self) -> Self:
        RoutingGatewayIntent.model_validate(self.model_dump())
        return self


class SetupRoleSelection(CoreModel):
    """Role assignments collected before protocol details."""

    control: ControlPlaneIntent
    exits: list[SetupExitRole] = Field(min_length=1)
    transparent_relays: list[SetupRelayRole] = Field(default_factory=list)
    routing_gateways: list[SetupGatewayRole] = Field(default_factory=list)
    harden: bool = True
    forward_client_ips: bool = False

    @model_validator(mode="after")
    def reject_duplicate_ids(self) -> Self:
        ids = [
            *[exit_.id for exit_ in self.exits],
            *[relay.id for relay in self.transparent_relays],
            *[gateway.id for gateway in self.routing_gateways],
        ]
        if len(ids) != len(set(ids)):
            raise ValueError("Each setup role needs a unique workload ID.")
        exit_ids = {exit_.id for exit_ in self.exits}
        gateways = {gateway.id: gateway for gateway in self.routing_gateways}
        for relay in self.transparent_relays:
            if relay.exit_ref not in exit_ids:
                raise ValueError(f"Relay {relay.id} references unknown exit {relay.exit_ref!r}.")
            if relay.gateway_ref:
                gateway = gateways.get(relay.gateway_ref)
                if gateway is None:
                    raise ValueError(f"Relay {relay.id} references unknown routing gateway {relay.gateway_ref!r}.")
                if relay.protocol_path_ref != gateway.bridge_path_ref:
                    raise ValueError(f"Relay {relay.id} must use its routing gateway's Reality path blueprint.")
                if relay.reality_sni:
                    raise ValueError(f"Relay {relay.id} must inherit its routing gateway's Reality SNI.")
        relay_targets = {relay.gateway_ref for relay in self.transparent_relays if relay.gateway_ref}
        for gateway in self.routing_gateways:
            if (gateway.reality_xhttp or gateway.bridge_transport == "xhttp") and self.control.backend != "meridian":
                raise ValueError("XHTTP over Reality requires the Meridian control backend.")
            if gateway.relay_only and gateway.id not in relay_targets:
                raise ValueError(f"Relay-only gateway {gateway.id} requires at least one relay targeting it.")
            if gateway.relay_only and not self.harden:
                raise ValueError(f"Relay-only gateway {gateway.id} requires server hardening.")
        return self


class SetupExitPaths(CoreModel):
    """Protocol paths and optional Telegram WEB proxy selected for one exit role."""

    exit_ref: TopologyIdValue
    paths: list[ProtocolPathIntent] = Field(min_length=1)
    telegram_web_proxy: TelegramWebProxyIntent | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
    )


class SetupPathSelection(CoreModel):
    """Complete protocol choices for all selected exits."""

    exits: list[SetupExitPaths] = Field(min_length=1)

    @model_validator(mode="after")
    def reject_duplicate_exit_paths(self) -> Self:
        refs = [selection.exit_ref for selection in self.exits]
        if len(refs) != len(set(refs)):
            raise ValueError("Configure protocol paths for each exit once.")
        return self


class SetupRoutingSelection(CoreModel):
    """Default egress, ordered routes, and optional failover pools."""

    default_egress_ref: TopologyIdValue
    egress_pools: list[EgressPoolIntent] = Field(default_factory=list)
    routes: list[OrderedRouteIntent] = Field(default_factory=list)


class SetupAccessSelection(CoreModel):
    """Human access and canonical subscription delivery choices."""

    access: AccessIntent = Field(default_factory=AccessIntent)
    people: list[UserCreate] = Field(default_factory=list, exclude_if=lambda value: not value)
    access_profiles: list[AccessProfileIntent] = Field(default_factory=list, exclude_if=lambda value: not value)
    delivery: DeliveryIntent = Field(default_factory=DeliveryIntent)

    @model_validator(mode="before")
    @classmethod
    def lift_legacy_people(cls, value: Any) -> Any:
        if not isinstance(value, dict) or not isinstance(value.get("access"), dict):
            return value
        access = dict(value["access"])
        names = {key: access.pop(key) for key in ("users", "display_names", "creation_settings") if key in access}
        if not names:
            return value
        if "people" in value:
            raise ValueError("Setup draft contains both legacy people and people seeds")
        seeds = PeopleSeeds.model_validate(names)
        requests = [
            UserCreate(
                username=name,
                display_name=seeds.display_names.get(name, ""),
                **(seeds.creation_settings[name].to_data() if name in seeds.creation_settings else {}),
            )
            for name in seeds.users
        ]
        return {**value, "access": access, "people": requests}


class SetupDraft(CoreModel):
    """Versioned, secret-free progress for the resumable setup journey."""

    schema_version: SetupSchema = Field(default="meridian.setup/v1", alias="schema")
    revision: int = Field(default=0, ge=0)
    current_stage: SetupStage = "servers"
    completed_stages: list[SetupStage] = Field(default_factory=list)
    server_refs: list[ServerReferenceValue] = Field(default_factory=list)
    server_metadata: dict[ServerReferenceValue, ServerMetadata] = Field(
        default_factory=dict, exclude_if=lambda metadata: not metadata
    )
    peer_mtu: list[PeerMtuIntent] = Field(default_factory=list, max_length=64, exclude_if=lambda value: not value)
    roles: SetupRoleSelection | None = None
    paths: SetupPathSelection | None = None
    routing: SetupRoutingSelection | None = None
    access: SetupAccessSelection | None = None
    review_hash: str = ""
    applied_plan_hash: str = ""
    verified_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_intent(cls, intent: SetupIntent) -> SetupDraft:
        """Start the resumable journey at review for a complete typed intent."""
        server_refs = intent.declared_server_refs()
        roles = SetupRoleSelection(
            control=intent.control,
            harden=intent.harden,
            forward_client_ips=intent.forward_client_ips,
            exits=[
                SetupExitRole(
                    id=exit_.id,
                    name=exit_.name,
                    server_ref=exit_.server_ref,
                    region=exit_.region,
                    warp=exit_.warp,
                    geo_block=exit_.geo_block,
                    block_bittorrent=exit_.block_bittorrent,
                    egress_address=exit_.egress_address,
                    egress_overrides=exit_.egress_overrides,
                )
                for exit_ in intent.exits
            ],
            transparent_relays=[
                SetupRelayRole(
                    id=relay.id,
                    hop_server_refs=relay.hop_server_refs,
                    exit_ref=relay.exit_ref,
                    gateway_ref=relay.gateway_ref,
                    protocol_path_ref=relay.protocol_path_ref,
                    listen_port=relay.listen_port,
                    reality_sni=relay.reality_sni,
                )
                for relay in intent.transparent_relays
            ],
            routing_gateways=[
                SetupGatewayRole(
                    id=gateway.id,
                    server_ref=gateway.server_ref,
                    bridge_path_ref=gateway.bridge_path_ref,
                    relay_only=gateway.relay_only,
                    reality_xhttp=gateway.reality_xhttp,
                    reality_xhttp_path=gateway.reality_xhttp_path,
                    bridge_transport=gateway.bridge_transport,
                )
                for gateway in intent.routing_gateways
            ],
        )
        return cls(
            current_stage="review",
            completed_stages=list(SETUP_STAGE_ORDER[:5]),
            server_refs=server_refs,
            server_metadata=intent.server_metadata,
            peer_mtu=intent.peer_mtu,
            roles=roles,
            paths=SetupPathSelection(
                exits=[
                    SetupExitPaths(
                        exit_ref=exit_.id,
                        paths=exit_.paths,
                        telegram_web_proxy=exit_.telegram_web_proxy,
                    )
                    for exit_ in intent.exits
                ]
            ),
            routing=SetupRoutingSelection(
                default_egress_ref=intent.default_egress_ref,
                egress_pools=intent.egress_pools,
                routes=intent.routes,
            ),
            access=SetupAccessSelection(
                access=intent.access,
                access_profiles=intent.access_profiles,
                delivery=intent.delivery,
            ),
        )

    @model_validator(mode="after")
    def validate_progress(self) -> Self:
        if len(self.server_refs) != len(set(self.server_refs)):
            raise ValueError("Select each saved server once.")
        expected = list(SETUP_STAGE_ORDER[: len(self.completed_stages)])
        if self.completed_stages != expected:
            raise ValueError("Completed setup stages must form an ordered prefix.")
        current_index = SETUP_STAGE_ORDER.index(self.current_stage)
        completed_count = len(self.completed_stages)
        if completed_count > current_index and not (
            self.current_stage == "handoff" and completed_count == len(SETUP_STAGE_ORDER)
        ):
            raise ValueError("Completed setup stages cannot be ahead of the current stage.")
        return self

    def invalidate_from(self, stage: SetupStage) -> SetupDraft:
        """Return a draft with the edited stage and every dependent stage invalidated."""
        stage_index = SETUP_STAGE_ORDER.index(stage)
        if self.peer_mtu and stage_index <= SETUP_STAGE_ORDER.index("roles"):
            raise ValueError("Peer MTU routes must be edited via a reviewed fleet import.")
        if (
            stage_index <= SETUP_STAGE_ORDER.index("roles")
            and self.roles
            and any(gateway.relay_only for gateway in self.roles.routing_gateways)
        ):
            raise ValueError("Relay-only gateway roles must be edited via a reviewed fleet import.")
        updates: dict[str, object] = {
            "revision": self.revision + 1,
            "current_stage": stage,
            "completed_stages": list(SETUP_STAGE_ORDER[:stage_index]),
        }
        if stage_index <= SETUP_STAGE_ORDER.index("servers"):
            updates["server_refs"] = []
        if stage_index <= SETUP_STAGE_ORDER.index("roles"):
            updates["roles"] = None
        if stage_index <= SETUP_STAGE_ORDER.index("paths"):
            updates["paths"] = None
        if stage_index <= SETUP_STAGE_ORDER.index("routing"):
            updates["routing"] = None
        if stage_index <= SETUP_STAGE_ORDER.index("access"):
            updates["access"] = None
        if stage_index <= SETUP_STAGE_ORDER.index("review"):
            updates["review_hash"] = ""
        if stage_index <= SETUP_STAGE_ORDER.index("apply"):
            updates["applied_plan_hash"] = ""
        if stage_index <= SETUP_STAGE_ORDER.index("verify"):
            updates["verified_at"] = ""
        return self.model_copy(update=updates)

    def complete_current_stage(self) -> SetupDraft:
        """Advance after validating that the current stage has durable data."""
        self._require_current_stage_data()
        current_index = SETUP_STAGE_ORDER.index(self.current_stage)
        completed = list(SETUP_STAGE_ORDER[: current_index + 1])
        next_stage = SETUP_STAGE_ORDER[min(current_index + 1, len(SETUP_STAGE_ORDER) - 1)]
        return self.model_copy(
            update={
                "revision": self.revision + 1,
                "current_stage": next_stage,
                "completed_stages": completed,
            }
        )

    def to_intent(self) -> SetupIntent:
        """Build complete compiler input or reject an incomplete draft."""
        if self.roles is None or self.paths is None or self.routing is None or self.access is None:
            raise ValueError("Setup is incomplete; finish roles, paths, routing, and access before review.")

        selected_servers = set(self.server_refs)
        role_servers = {
            self.roles.control.server_ref,
            *[exit_.server_ref for exit_ in self.roles.exits],
            *[server_ref for relay in self.roles.transparent_relays for server_ref in relay.hop_server_refs],
            *[gateway.server_ref for gateway in self.roles.routing_gateways],
        }
        missing_servers = sorted(role_servers - selected_servers)
        if missing_servers:
            raise ValueError(f"Roles reference servers outside the saved selection: {', '.join(missing_servers)}.")

        paths_by_exit = {selection.exit_ref: selection for selection in self.paths.exits}
        role_exit_ids = {exit_.id for exit_ in self.roles.exits}
        if set(paths_by_exit) != role_exit_ids:
            raise ValueError("Configure exactly one protocol-path set for every selected exit.")

        exits = [
            ExitIntent(
                id=exit_.id,
                name=exit_.name,
                server_ref=exit_.server_ref,
                region=exit_.region,
                paths=paths_by_exit[exit_.id].paths,
                warp=exit_.warp,
                geo_block=exit_.geo_block,
                block_bittorrent=exit_.block_bittorrent,
                egress_address=exit_.egress_address,
                egress_overrides=exit_.egress_overrides,
                telegram_web_proxy=paths_by_exit[exit_.id].telegram_web_proxy,
            )
            for exit_ in self.roles.exits
        ]
        relays = [
            TransparentRelayIntent(
                id=relay.id,
                hop_server_refs=relay.hop_server_refs,
                exit_ref=relay.exit_ref,
                gateway_ref=relay.gateway_ref,
                protocol_path_ref=relay.protocol_path_ref,
                listen_port=relay.listen_port,
                reality_sni=relay.reality_sni,
            )
            for relay in self.roles.transparent_relays
        ]
        gateways = [
            RoutingGatewayIntent(
                id=gateway.id,
                server_ref=gateway.server_ref,
                bridge_path_ref=gateway.bridge_path_ref,
                relay_only=gateway.relay_only,
                reality_xhttp=gateway.reality_xhttp,
                reality_xhttp_path=gateway.reality_xhttp_path,
                bridge_transport=gateway.bridge_transport,
            )
            for gateway in self.roles.routing_gateways
        ]
        intent = SetupIntent(
            peer_mtu=self.peer_mtu,
            server_metadata={ref: metadata for ref, metadata in self.server_metadata.items() if ref in role_servers},
            control=self.roles.control,
            exits=exits,
            transparent_relays=relays,
            routing_gateways=gateways,
            egress_pools=self.routing.egress_pools,
            routes=self.routing.routes,
            default_egress_ref=self.routing.default_egress_ref,
            access=self.access.access,
            access_profiles=self.access.access_profiles,
            delivery=self.access.delivery,
            harden=self.roles.harden,
            forward_client_ips=self.roles.forward_client_ips,
        )

        known_profiles = {DEFAULT_ACCESS_PROFILE, *(profile.id for profile in intent.access_profiles)}
        for request in self.access.people:
            unknown = set(request.profiles) - known_profiles
            if unknown:
                raise ValueError(f"Initial profiles for {request.name} are unknown: {', '.join(sorted(unknown))}.")
            try:
                resolve_delivery_policy(intent.delivery, profiles=request.profiles)
            except DeliveryPolicyResolutionError as exc:
                raise ValueError(f"Initial profiles for {request.name}: {exc}") from None
        return intent

    def _require_current_stage_data(self) -> None:
        stage = self.current_stage
        if stage == "servers" and not self.server_refs:
            raise ValueError("Select at least one saved server before continuing.")
        if stage == "roles" and self.roles is None:
            raise ValueError("Assign server roles before continuing.")
        if stage == "paths" and self.paths is None:
            raise ValueError("Configure protocol paths before continuing.")
        if stage == "routing" and self.routing is None:
            raise ValueError("Choose routing and failover behavior before continuing.")
        if stage == "access" and self.access is None:
            raise ValueError("Choose access and subscription delivery before continuing.")
        if stage == "review":
            self.to_intent()
            if not self.review_hash:
                raise ValueError("Review the compiled plan before applying it.")
        if stage == "apply" and not self.applied_plan_hash:
            raise ValueError("Apply must finish before verification.")
        if stage == "verify" and not self.verified_at:
            raise ValueError("Live verification must finish before handoff.")
