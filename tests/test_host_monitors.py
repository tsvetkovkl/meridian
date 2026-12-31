"""Monitor enrollment is independent of Xray and cannot acquire a workload."""

from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from meridian.control.command_models import ReconcileCreate
from meridian.control.errors import ServiceError
from meridian.control.host_monitors import monitor_node_id, relay_monitor_candidates
from meridian.control.models import NodeSpec
from meridian.control.service import ControlService
from meridian.control.ui_views import fleet_view
from meridian.core.agent_protocol import ObservedStateReport, PollRequest, StatsReport
from tests.support.capacity import NOW, capacity_report
from tests.support.control_service import FLEET_ID

INTENT = {
    "control": {"server_ref": "srv-gw"},
    "routing_gateways": [{"id": "gateway", "server_ref": "srv-gw"}],
    "exits": [{"id": "exit", "server_ref": "srv-exit"}],
    "transparent_relays": [
        {"id": "relay", "hop_server_refs": ["srv-relay", "srv-gw"]},
        {"id": "other", "hop_server_refs": ["srv-relay", "srv-exit"]},
    ],
}
MONITOR = monitor_node_id("srv-relay")


def test_physical_relay_candidates_are_unique_and_exclude_workloads() -> None:
    assert relay_monitor_candidates(INTENT) == {MONITOR: "srv-relay"}
    assert relay_monitor_candidates({}) == {}


def test_only_reviewed_relay_can_enroll_and_report_host_capacity(tmp_path: Path) -> None:
    service = ControlService(
        tmp_path / "control.db",
        fleet_id=FLEET_ID,
        version="4.0.0",
        clock=lambda: datetime.fromisoformat(NOW).timestamp(),
    )
    try:
        with pytest.raises(ServiceError, match="applied standalone relay"):
            service.grant_enrollment(MONITOR)
        with patch.object(service.people, "intent", return_value=SimpleNamespace(intent=INTENT)):
            service.grant_enrollment(MONITOR)
            with pytest.raises(ServiceError, match="applied standalone relay"):
                service.grant_enrollment(monitor_node_id("srv-gw"))
        assert service.host_monitors.server_ref(MONITOR) == "srv-relay"
        assert service.node_spec(MONITOR) is None
        service.node_seen(MONITOR, "0.2.17", capabilities=["capacity_telemetry"])
        raw = capacity_report(xray=None)
        raw.update(node_id=MONITOR, applied=None)
        raw["health"]["checks"] = []
        raw["versions"]["xray"] = None
        service.report(MONITOR, ObservedStateReport.model_validate(raw), raw)
        assert service.capacity.current(MONITOR).status == "current"
        assert service.node_status(MONITOR).revision is None
        assert service.node_status(MONITOR).active_users is None
        with patch.object(service.people, "intent", return_value=SimpleNamespace(intent=INTENT, revision=1)):
            view = fleet_view(service)
        relay = next(row for row in view.physical_servers if row.server_ref == "srv-relay")
        assert relay.monitor is not None and relay.monitor.capacity.status == "current"
        assert not relay.node_ids and not view.servers
        with pytest.raises(ServiceError, match="telemetry only"):
            service.put_node_spec(MONITOR, NodeSpec(resources=[]))
        with pytest.raises(ServiceError, match="telemetry only"):
            service.issue_command(MONITOR, ReconcileCreate())
        with pytest.raises(ServiceError, match="telemetry only"):
            service.record_stats(
                MONITOR,
                StatsReport(counter_epoch="80c5b659-5aad-425c-a786-512ad6a86ac1", seq=1, collected_at=NOW, users=[]),
            )
        poll = service.poll(MONITOR, PollRequest(have=None, wait_seconds=0))
        assert poll["desired"] is None and poll["commands"] == []
        raw["versions"]["xray"] = "26.7.28"
        with pytest.raises(ServiceError, match="workload evidence"):
            service.report(MONITOR, ObservedStateReport.model_validate(raw), raw)
    finally:
        service.close()


def test_existing_workload_identity_is_not_taken_over(tmp_path: Path) -> None:
    service = ControlService(tmp_path / "control.db", fleet_id=FLEET_ID, version="4.0.0")
    try:
        service.put_node_spec(MONITOR, NodeSpec(resources=[]))
        with patch.object(service.people, "intent", return_value=SimpleNamespace(intent=INTENT)):
            with pytest.raises(ServiceError, match="conflicts"):
                service.grant_enrollment(MONITOR)
        assert service.node_spec(MONITOR) is not None
        assert service.host_monitors.server_ref(MONITOR) is None
    finally:
        service.close()


def test_first_monitor_grant_requires_exact_idle_revision_and_cannot_reissue(tmp_path: Path) -> None:
    service = ControlService(tmp_path / "control.db", fleet_id=FLEET_ID, version="4.0.0")
    try:
        applied = SimpleNamespace(intent=INTENT, revision=3)
        fence = SimpleNamespace(record=SimpleNamespace(revision=3, lease_holder=""))
        with (
            patch.object(service.people, "intent", return_value=applied),
            patch.object(service.revisions, "fence", return_value=fence),
        ):
            with pytest.raises(ServiceError, match="generation changed"):
                service.grant_host_monitor_enrollment(MONITOR, 2)
            fence.record.lease_holder = "apply"
            with pytest.raises(ServiceError, match="generation changed"):
                service.grant_host_monitor_enrollment(MONITOR, 3)
            fence.record.lease_holder = ""
            with pytest.raises(ServiceError, match="standalone relay"):
                service.grant_host_monitor_enrollment("main", 3)
            grant = service.grant_host_monitor_enrollment(MONITOR, 3)
            assert grant.node_id == MONITOR
            assert service.host_monitors.server_ref(MONITOR) == "srv-relay"
            with pytest.raises(ServiceError, match="already exists"):
                service.grant_host_monitor_enrollment(MONITOR, 3)
    finally:
        service.close()
