"""The Servers screen shows reviewed billing evidence with a local edit action."""

from __future__ import annotations

import json

import pytest

from meridian.control.ui_routes import UI_DIR
from tests.support.console_dom import needs_console_dom, run_console

pytestmark = needs_console_dom


@pytest.mark.parametrize("locale", ["en", "ru", "fa", "zh"])
def test_server_allowance_cards_show_usage_payment_attention_and_the_edit_action(locale: str) -> None:
    usage = {
        "server_ref": "srv-a",
        "node_id": "main",
        "measurement": "accepted_user_traffic",
        "metadata": {
            "allowance_bytes": 1024**3,
            "reset_day": 31,
            "provider": "<img src=x onerror='window.pwned=1'>",
            "pay_on": "2026-10-31",
            "pay_every": "month",
        },
        "used_bytes": 1024**3,
        "lifetime_bytes": 2 * 1024**3,
        "period_start": "2026-10-31T00:00:00Z",
        "period_end": "2026-11-30T00:00:00Z",
        "counting_since": "2026-11-01T00:00:00Z",
        "next_payment_on": "2026-11-30",
    }
    result = run_console(
        "servers",
        locale,
        {
            "server_usage": [usage],
            "server_attention": [
                {
                    "server_ref": "srv-a",
                    "reasons": ["allowance_exceeded", "payment_due"],
                    "usage": usage,
                }
            ],
        },
    )
    catalog = json.loads((UI_DIR / f"locales/{locale}.json").read_text())
    assert catalog["presentation.billing_edit"] in result["text"]
    for key in (
        "server_allowance.approximate",
        "server_allowance.since",
        "server_allowance.allowance_exceeded",
        "server_allowance.payment_due",
    ):
        assert catalog[key].split("{")[0] in result["text"]
    assert "2026-11-30" in result["text"] and "2026-10-31" in result["text"]
    assert result["allowanceLocalized"] and result["periodIsolated"]
    assert "<img" in result["text"] and result["images"] == 0 and not result["pwned"]
    assert all(event["method"] == "GET" and event["url"] == "ui/api/fleet" for event in result["requests"])


@pytest.mark.parametrize("locale", ["en", "ru", "fa", "zh"])
def test_relay_payment_cards_say_not_measured(locale: str) -> None:
    usage = {
        "server_ref": "srv-relay",
        "node_id": None,
        "measurement": "not_measured",
        "metadata": {
            "allowance_bytes": 1024**4,
            "reset_day": 1,
            "provider": "Example provider",
            "pay_on": "2026-11-15",
            "pay_every": None,
        },
        "used_bytes": None,
        "lifetime_bytes": None,
        "period_start": None,
        "period_end": None,
        "counting_since": None,
        "next_payment_on": "2026-11-15",
    }
    result = run_console(
        "servers",
        locale,
        {
            "servers": [],
            "server_usage": [usage],
            "server_attention": [
                {
                    "server_ref": "srv-relay",
                    "reasons": ["payment_overdue"],
                    "usage": usage,
                }
            ],
        },
    )
    assert "srv-relay" in result["text"]
    catalog = json.loads((UI_DIR / f"locales/{locale}.json").read_text())
    assert catalog["presentation.billing_edit"] in result["text"]
    assert catalog["server_allowance.not_measured"] in result["text"]
    assert catalog["server_allowance.payment_overdue"] in result["text"]
    assert "0 B" not in result["text"]


@pytest.mark.parametrize(("live", "dot"), [(True, "dot-ok"), (False, "dot-err"), (None, "dot-neutral")])
@pytest.mark.parametrize("locale", ["en", "ru", "fa", "zh"])
def test_relay_card_uses_shared_server_heading_and_reachability_dot(locale: str, live: bool | None, dot: str) -> None:
    monitor = None if live is None else {
        "live": live,
        "runtime_available": False,
        "runtime": None,
        "last_seen_at": None,
        "agent_version": None,
        "capacity": {"status": "not_reported"},
    }
    result = run_console("servers", locale, {
        "servers": [],
        "physical_servers": [{
            "server_ref": "srv-relay",
            "name": "relay-example",
            "roles": ["relay"],
            "node_ids": [],
            "monitor": monitor,
        }],
        "server_usage": [{
            "server_ref": "srv-relay",
            "node_id": None,
            "measurement": "not_measured",
            "metadata": {},
        }],
    })
    assert result["serverHeaders"] == [{"name": "relay-example", "dot": "dot " + dot, "roleBelow": True}]
    if live is not None:
        catalog = json.loads((UI_DIR / f"locales/{locale}.json").read_text())
        assert catalog["servers.realm_unverified"] in result["text"]


@pytest.mark.parametrize("locale", ["en", "ru", "fa", "zh"])
@pytest.mark.parametrize(("statuses", "live", "fresh", "key"), [
    (["pass"], True, True, "realm_present"),
    (["fail"], True, True, "realm_failed"),
    (["warn"], True, True, "realm_unknown"),
    (["pass", "fail"], True, True, "realm_unknown"),
    (["pass"], False, True, "realm_unverified"),
    (["pass"], True, False, "realm_unverified"),
    ([], True, True, "realm_unverified"),
])
def test_relay_process_evidence_in_card_and_table(
    locale: str, statuses: list[str], live: bool, fresh: bool, key: str,
) -> None:
    health = {
        "checks": [{"name": "realm-processes", "status": value} for value in statuses],
        "uptime_seconds": 3600, "disk_free_bytes": 1000000,
    }
    monitor = {
        "live": live, "runtime_available": fresh, "runtime": {"health": health},
        "last_seen_at": None, "agent_version": "0.2.21", "capacity": {"status": "not_reported"},
    }
    result = run_console("servers", locale, {
        "servers": [],
        "physical_servers": [{
            "server_ref": "srv-relay", "name": "relay-example", "roles": ["relay"],
            "node_ids": [], "monitor": monitor,
        }],
        "server_usage": [{
            "server_ref": "srv-relay", "node_id": None, "measurement": "not_measured", "metadata": {},
        }],
    })
    catalog = json.loads((UI_DIR / f"locales/{locale}.json").read_text())
    assert result["text"].count(catalog["servers." + key]) == 2
    if key != "realm_unverified":
        assert result["text"].count(catalog["servers.route_unverified"]) == 2
    if key != "realm_present":
        assert catalog["servers.realm_present"] not in result["text"]


@pytest.mark.parametrize("state, label", [("pass", "tcp_ok"), ("fail", "peer_fail"), ("warn", "peer_unknown")])
def test_tcp_checks_are_independent_from_forwarding(state: str, label: str) -> None:
    checks = [{"name": name, "status": "pass"} for name in ("realm-processes", "relay-listener")]
    checks.append({"name": "relay-upstream", "status": state})
    result = run_console("servers", "en", {
        "servers": [],
        "physical_servers": [{
            "server_ref": "relay", "name": "test", "roles": ["relay"], "node_ids": [],
            "monitor": {
                "live": True, "runtime_available": True, "capacity": {"status": "not_reported"},
                "runtime": {"health": {"checks": checks, "uptime_seconds": 10, "disk_free_bytes": 100}},
            },
        }],
        "server_usage": [{"server_ref": "relay", "measurement": "not_measured", "metadata": {}}],
    })
    catalog = json.loads((UI_DIR / "locales/en.json").read_text())
    assert catalog["servers." + label] in result["text"]
    assert catalog["servers.forward_unverified"] in result["text"]
    assert (catalog["servers.tcp_ok"] in result["text"]) == (state == "pass")
