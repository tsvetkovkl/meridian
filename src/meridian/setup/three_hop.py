"""Recognize the dedicated three-server setup layout."""

from typing import NamedTuple

from meridian.core.topology import SetupIntent


class Chain(NamedTuple):
    relay: str
    gateway: str
    exit: str


def selected_chain(intent: SetupIntent) -> Chain | None:
    if len(intent.transparent_relays) != 1 or len(intent.routing_gateways) != 1 or len(intent.exits) != 1:
        return None
    relay, gateway, exit_ = intent.transparent_relays[0], intent.routing_gateways[0], intent.exits[0]
    if (
        len(relay.hop_server_refs) != 1
        or not gateway.relay_only
        or relay.gateway_ref != gateway.id
        or intent.control.server_ref != gateway.server_ref
        or relay.exit_ref != exit_.id
    ):
        return None
    chain = Chain(relay.hop_server_refs[0], gateway.server_ref, exit_.server_ref)
    return chain if len(set(chain)) == 3 else None
