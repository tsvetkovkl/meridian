"""The owner view keeps reviewed physical roles separate from agent reports."""

from meridian.control.ui_views import physical_server_views


def test_order_and_colocated_roles() -> None:
    intent = {
        "control": {"server_ref": "srv-gw"},
        "exits": [{"id": "exit-a", "name": "Exit A", "server_ref": "srv-exit"}],
        "routing_gateways": [{"id": "gateway-a", "server_ref": "srv-gw"}],
        "transparent_relays": [
            {"id": "relay-a", "hop_server_refs": ["srv-relay", "srv-hop"]},
            {"id": "relay-b", "hop_server_refs": ["srv-relay"]},
        ],
    }
    rows = physical_server_views(intent)
    assert [row.server_ref for row in rows] == ["srv-relay", "srv-hop", "srv-gw", "srv-exit"]
    assert rows[0].name == "relay-a"
    assert rows[0].roles == ["relay"] and not rows[0].node_ids
    assert rows[2].roles == ["gateway", "control"]
    assert rows[2].node_ids == ["gateway-a"]
    assert rows[3].name == "Exit A"


def test_empty_intent() -> None:
    assert physical_server_views({}) == []
