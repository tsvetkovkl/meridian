"""Automatic relay monitoring uses first-only enrollment and read-only rechecks."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, Mock, patch

from meridian.reconciler import relay_monitor_auto as auto
from meridian.reconciler import relay_tcp as tcp
from meridian.reconciler.relay_monitor_preflight import RelayMonitorPreview
from meridian.reconciler.resources import ResourceReconcileError


class TestAutoMonitor(TestCase):
    def setUp(self) -> None:
        self.cluster = Mock()
        self.intent = self.cluster.topology_intent
        self.chain = SimpleNamespace(gateway_ref="gw", hop_server_refs=["relay"])
        self.intent.transparent_relays = [self.chain]
        self.intent.model_dump.return_value = {"transparent_relays": [vars(self.chain)]}
        self.registry = Mock()
        self.registry.find.return_value.id = "relay"
        self.registry.find.return_value.runs_here.return_value = False
        self.conn = Mock()
        self.conn.run.return_value.returncode = self.conn.put_text.return_value.returncode = 0
        self.client = MagicMock()
        self.client.node.return_value = None
        self.unit = "netfwd-0123456789abcdef.service"
        identity = ("node", 5, (self.unit,))
        preview = RelayMonitorPreview("relay", "node", 5, "x86_64", "0.2.22+test", "a" * 64, (self.unit,), "200")
        self.enterContext(patch.object(auto, "ControlClient")).return_value.__enter__.return_value = self.client
        self.review = self.enterContext(patch.object(auto, "reviewed_relay_topology", return_value=identity))
        self.preview = self.enterContext(patch.object(auto, "preview_relay_monitor", return_value=preview))
        self.install = self.enterContext(patch.object(auto, "install_relay_monitor"))
        self.install.side_effect = lambda *args, prepare_checks: prepare_checks()
        self.enterContext(patch.object(auto, "verify_allowlist"))
        self.endpoints = self.enterContext(patch.object(tcp, "endpoints", return_value=Mock(unit=self.unit)))
        self.stage = self.enterContext(patch.object(tcp, "stage_checks"))
        self.verify = self.enterContext(patch.object(tcp, "verify_checks"))

    def finish(self) -> int:
        return auto.finish_monitors(self.cluster, self.registry, {"relay": self.conn})

    def test_install_then_repeat(self) -> None:
        self.assertEqual(self.finish(), 1)
        self.conn.put_text.assert_called_once_with(auto.REALM_CONFIG, self.unit + "\n", mode="644", timeout=15)
        self.conn.reset_mock()
        self.client.node.return_value = Mock()
        self.assertEqual(self.finish(), 0)
        self.install.assert_called_once()
        self.stage.assert_called_once()
        self.assertEqual(self.verify.call_count, 2)
        self.assertFalse(self.conn.mock_calls)

    def test_existing_unhealthy_is_never_replaced(self) -> None:
        self.client.node.return_value = Mock()
        self.verify.side_effect = ResourceReconcileError("missing evidence")
        with self.assertRaisesRegex(ResourceReconcileError, "missing evidence"):
            self.finish()
        self.install.assert_not_called()
        self.preview.assert_not_called()
        self.assertFalse(self.conn.mock_calls)

    def test_partial_config_refuses_enrollment(self) -> None:
        self.conn.run.return_value.returncode = 1
        with self.assertRaisesRegex(ResourceReconcileError, "inaccessible"):
            self.finish()
        self.install.assert_not_called()

    def test_old_build(self) -> None:
        self.preview.return_value = Mock(node_id="node", revision=5, realm_units=(self.unit,), agent_version="0.2.21")
        with self.assertRaisesRegex(ResourceReconcileError, "Upgrade"):
            self.finish()
        self.install.assert_not_called()

    def test_changed_endpoint(self) -> None:
        self.endpoints.side_effect = [Mock(), Mock()]
        with self.assertRaisesRegex(ResourceReconcileError, "endpoints changed"):
            self.finish()
        self.install.assert_not_called()

    def test_changed_revision_during_setup(self) -> None:
        self.review.side_effect = [self.review.return_value] * 2 + [("node", 6, (self.unit,))]
        with self.assertRaisesRegex(ResourceReconcileError, "revision"):
            self.finish()
        self.stage.assert_not_called()
        self.conn.put_text.assert_not_called()

    def test_shared_or_multihop(self) -> None:
        self.intent.model_dump.return_value["exits"] = [{"server_ref": "relay"}]
        self.assertEqual(self.finish(), 0)
        self.intent.model_dump.return_value["exits"] = []
        self.chain.hop_server_refs.append("other")
        self.assertEqual(self.finish(), 0)
        self.review.assert_not_called()


class TestMonitorEvidence(TestCase):
    def test_existing_checks(self) -> None:
        conn, client = Mock(), Mock()
        review = tcp.Review("relay", "node", 5, "realm.service", "gateway", 443, 21443, "", "", "private")
        names = ("realm-processes", "relay-listener", "relay-upstream")
        checks = [SimpleNamespace(name=name, status="pass") for name in names]
        status = Mock(agent_version="0.2.22+dev")
        status.runtime.health.checks = checks
        client.node.return_value = status
        status.node_id = "node"
        status.revision = status.spec_sha256 = status.applied = status.reported = None
        status.failed = []
        status.runtime.versions.xray = None
        status.runtime.versions.agent = status.agent_version
        status.capacity.status = "current"
        self.enterContext(patch.object(tcp, "_require_digest"))
        for method in ("verify_allowlist", "_root_file", "_realm_evidence", "_digest", "_self_check"):
            self.enterContext(patch.object(tcp.admission, method))
        unit = (
            "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n"
            f"FragmentPath={tcp.admission.MONITOR_UNIT_PATH}\nDropInPaths={tcp.DROP}\n"
            "NeedDaemonReload=no\nMainPID=123"
        )
        conn.run.return_value = SimpleNamespace(returncode=0, stdout=unit)
        tcp.verify_checks(conn, client, review)
        for bad in (checks[:2], checks + checks[:1], checks[:2] + [SimpleNamespace(name=names[2], status="fail")]):
            status.runtime.health.checks = bad
            with self.assertRaisesRegex(ResourceReconcileError, "passing Realm"):
                tcp.verify_checks(conn, client, review)
        status.runtime.health.checks = checks
        conn.run.return_value.stdout = unit.replace(tcp.DROP, "/unexpected")
        with self.assertRaisesRegex(ResourceReconcileError, "Monitor unit"):
            tcp.verify_checks(conn, client, review)
        self.assertTrue(all(call.args[0].startswith("systemctl show ") for call in conn.run.call_args_list))
        conn.put_text.assert_not_called()
