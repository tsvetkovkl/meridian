"""Versioned digest for runtime renderers outside compiler payload models."""

from __future__ import annotations

from meridian.compiler.models import COMPILER_VERSION, canonical_hash

# The three-hop wizard selects existing Realm and Xray payloads. Its prompts
# are local and must not trigger a renderer upgrade on existing fleets.
_RENDERER_MANIFEST = {
    "schema": "meridian.renderer-contract/v1",
    "compiler": COMPILER_VERSION,
    "agent-runtime": "capacity-telemetry-v13",
    "agent-spec": "reality-xhttp-bridge-v7",
    "control-subscriptions": "legacy-uuid-policy-v13",
    "control-commands": "cut-off-disclosures-v8",
    "pwa": "telegram-web-proxy-v9",
    "control-service": "host-monitor-admission-v82",
    "control-api": "reality-xhttp-v56",
    "control-ui": "relay-tcp-evidence-v86",
    "firewall": "ufw-comment-v2",
    "nginx": "web-proxy-decoy-v17",
    "realm": "neutral-systemd-musl-v3",
    "web-proxy": "telemt-web-v2",
    "server-baseline": "lean-packages-v4",
    "xray-workload": "reality-xhttp-bridge-v12",
}

RENDERER_CONTRACT = "meridian.renderer-contract/v1@sha256:" + canonical_hash(_RENDERER_MANIFEST)


def renderer_stamp(component: str) -> str:
    """One renderer's own stamp, for attestations that must not follow every other renderer's bump."""
    return f"{component}={_RENDERER_MANIFEST[component]}"
