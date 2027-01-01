"""Guided setup of a dedicated Relay, a Gateway with Control, and an Exit."""

from __future__ import annotations

import secrets
from collections.abc import Sequence

from meridian.commands.wizard_prompts import Choice, Prompter
from meridian.core.setup import SetupDraft, SetupGatewayRole, SetupRelayRole
from meridian.core.topology import SetupIntent, TopologyServerShelfItem
from meridian.i18n import t
from meridian.setup.three_hop import Chain, selected_chain


def pick_chain(prompt: Prompter, items: Sequence[TopologyServerShelfItem]) -> Chain | None:
    if len(items) != 3:
        return None
    if (
        prompt.choose(
            t("chain.layout"),
            [Choice("manual", t("chain.manual")), Choice("three", "Relay → Gateway + Control → Exit", t("chain.hint"))],
            default="manual",
        )
        == "manual"
    ):
        return None
    if len({item.host.casefold() for item in items}) != 3 or len({item.server_ref for item in items}) != 3:
        raise ValueError(t("chain.distinct"))
    choices = [Choice(item.server_ref, item.title, item.host) for item in items]
    relay = prompt.choose(t("chain.relay"), choices)
    gateway = prompt.choose(t("chain.gateway"), [item for item in choices if item.value != relay])
    exit_ref = next(item.value for item in choices if item.value not in {relay, gateway})
    prompt.say(t("chain.exit", server=next(item.title for item in items if item.server_ref == exit_ref)))
    return Chain(relay, gateway, exit_ref)


def chain_roles(prompt: Prompter, chain: Chain, exit_id: str) -> tuple[SetupRelayRole, SetupGatewayRole]:
    transports = [Choice("tcp", "VLESS + TCP + REALITY"), Choice("xhttp", "VLESS + XHTTP + REALITY (packet-up)")]
    entry = prompt.choose(t("chain.entry"), transports, default="tcp")
    bridge = prompt.choose(t("chain.bridge"), transports, default="tcp")
    gateway = SetupGatewayRole(
        id="gateway-main" if exit_id != "gateway-main" else "gateway-main-2",
        server_ref=chain.gateway,
        bridge_path_ref=f"{exit_id}-reality",
        relay_only=True,
        reality_xhttp=entry == "xhttp",
        reality_xhttp_path=secrets.token_hex(16) if entry == "xhttp" else "",
        bridge_transport="xhttp" if bridge == "xhttp" else "tcp",
    )
    relay = SetupRelayRole(
        id="relay-main" if exit_id != "relay-main" else "relay-main-2",
        hop_server_refs=[chain.relay],
        exit_ref=exit_id,
        gateway_ref=gateway.id,
        protocol_path_ref=gateway.bridge_path_ref,
    )
    return relay, gateway


def can_resume_chain(current: SetupIntent, draft: SetupDraft | None) -> bool:
    """A stored applied or interrupted chain must never be reconstructed from defaults."""
    if draft is None or draft.current_stage not in {"apply", "verify", "handoff"} or not draft.review_hash:
        return False
    if selected_chain(current) is None:
        return False
    try:
        return current == draft.to_intent()
    except ValueError:
        return False
