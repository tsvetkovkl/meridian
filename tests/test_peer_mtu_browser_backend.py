"""Browser review uses the real topology compiler and route fingerprint."""

from __future__ import annotations

import sys
import unittest
from subprocess import CompletedProcess
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock, patch

from meridian.compiler import compile_topology
from meridian.compiler.models import DeploymentContract, DeploymentTarget
from meridian.core.topology import ControlPlaneIntent
from meridian.peer_mtu_browser import Direction, LocalMtuBackend, MtuRefused
from tests.support.topology import single_exit_intent
from tests.test_peer_mtu_observer import PEER, REVIEW, SOURCE, snapshot


class TestBrowserBackend(unittest.TestCase):
    def setUp(self):
        self.intent = single_exit_intent(control=ControlPlaneIntent(server_ref="srv-control", backend="meridian"))
        self.contract = DeploymentContract(
            server_targets={
                "srv-exit": DeploymentTarget(host=SOURCE, user="root", port=22),
                "srv-control": DeploymentTarget(host=PEER, user="root", port=22),
            },
            runtime_pins={"test": "v1"}, renderer_contract="test",
        )
        self.cluster = SimpleNamespace(
            fleet_id="fleet-one", active_plan_hash=self.compile(self.intent).plan_hash,
            pending_plan_hash="", people_adoption=None, topology_intent=self.intent,
        )
        self.registry = MagicMock()
        self.registry.find.side_effect = {
            "srv-exit": SimpleNamespace(id="srv-exit", host=SOURCE, name="exit"),
            "srv-control": SimpleNamespace(id="srv-control", host=PEER, name="control"),
        }.get
        self.backend = LocalMtuBackend("fleet-one")
        self.backend.load = lambda: (self.cluster, self.cluster.topology_intent, self.registry)
        self.direction = Direction("srv-exit", "srv-control", 1450)
        self.runtime = MagicMock()
        self.runtime.review.side_effect = self.review
        self.runtime.inspect_intent.return_value = SimpleNamespace(fence_warning="", inspections=[])
        self.runtime.apply_intent.return_value = SimpleNamespace(all_succeeded=True, generation=2)
        helper = ModuleType("meridian.commands._helpers")
        helper.reviewed_runtime = MagicMock(return_value=self.runtime)
        self.helper = helper
        resolve = ModuleType("meridian.resolve")
        self.connection = MagicMock()
        self.connection.run.return_value = CompletedProcess([], 0, snapshot())
        resolve.connection_for_entry = MagicMock(return_value=self.connection)
        profiles = ModuleType("meridian.setup.profile_review")
        profiles.profile_review_needed = MagicMock(return_value=False)
        self.profiles = profiles
        self.enterContext(patch.dict(sys.modules, {
            helper.__name__: helper, resolve.__name__: resolve, profiles.__name__: profiles,
        }))
        candidate = self.enterContext(patch("meridian.reconciler.peer_mtu_lifecycle.PeerMtuLifecycleCandidate"))
        candidate.return_value.preflight.side_effect = lambda plan, cluster: SimpleNamespace(
            desired=tuple((r.logical_id, "stage") for r in plan.resources if r.payload.kind == "peer_mtu"),
            retiring=(),
        )

    def compile(self, intent):
        return compile_topology(intent, deployment_contract=self.contract)

    def review(self, draft, *, cluster):
        plan = self.compile(draft.to_intent())
        return SimpleNamespace(plan=plan, review_hash=plan.plan_hash, retiring=())

    def test_inventory_uses_ordered_friendly_labels_for_saved_routes(self):
        preview = self.backend.review(self.direction, "add")
        self.cluster.topology_intent = preview.intent
        servers, routes = self.backend.inventory()
        self.assertEqual(servers, [("srv-exit", f"exit ({SOURCE})"), ("srv-control", f"control ({PEER})")])
        self.assertEqual(routes, [f"exit ({SOURCE}) → control ({PEER}): MTU 1450, MSS 1410"])

    def test_review_reuses_real_fingerprint_and_scoped_runtime(self):
        preview = self.backend.review(self.direction, "add")
        route, = preview.intent.peer_mtu
        self.assertEqual(route.review_fingerprint, REVIEW.fingerprint)
        self.assertEqual(route.mtu, 1450)
        self.assertFalse(self.cluster.topology_intent.peer_mtu)
        self.runtime.apply_intent.assert_not_called()
        confirm = MagicMock()
        self.backend.apply(preview, confirm)
        self.helper.reviewed_runtime.assert_called_with(
            self.registry, self.cluster, peer_mtu_confirm=confirm, peer_mtu_only=True,
        )
        self.runtime.apply_intent.assert_called_once_with(preview.intent, expected_plan_hash=preview.review_hash)

    def test_changed_fingerprint_refuses_before_apply(self):
        preview = self.backend.review(self.direction, "add")
        self.connection.run.return_value = CompletedProcess([], 0, snapshot(matching=[
            {"dst": "default", "gateway": "198.51.100.1", "dev": "eth0", "metric": 200}
        ]))
        with self.assertRaisesRegex(MtuRefused, "changed"):
            self.backend.apply(preview, MagicMock())
        self.runtime.apply_intent.assert_not_called()

    def test_drift_and_profile_review_refuse(self):
        resource = next(r for r in self.compile(self.intent).resources if r.payload.kind != "peer_mtu")
        self.runtime.inspect_intent.return_value.inspections = [
            SimpleNamespace(action=SimpleNamespace(resource=resource), converged=False)
        ]
        with self.assertRaisesRegex(MtuRefused, "Another resource"):
            self.backend.review(self.direction, "add")
        self.profiles.profile_review_needed.return_value = True
        with self.assertRaisesRegex(MtuRefused, "access-profile"):
            self.backend.review(self.direction, "add")
        self.runtime.apply_intent.assert_not_called()
