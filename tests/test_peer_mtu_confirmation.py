"""Admission for peer MTU is interactive only, with no implicit confirmation."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from meridian.commands.peer_mtu_confirmation import confirm_route, confirmation_for
from meridian.reconciler.resources import ResourceReconcileError


class TestPeerMtuConfirmation(unittest.TestCase):
    def setUp(self):
        self.cluster = SimpleNamespace(active_generation=1, managed_bindings={})
        self.intent = SimpleNamespace(peer_mtu=[object()])

    def test_non_peer_plan_keeps_existing_automation(self):
        assert confirmation_for(
            self.cluster, SimpleNamespace(peer_mtu=[]), yes=True, machine_output=True,
        ) is None

    def test_legacy_list_bindings_keep_existing_automation_and_guard_retirement(self):
        intent = SimpleNamespace(peer_mtu=[])
        self.cluster.managed_bindings = [SimpleNamespace(resource_kind="host", active=True, generation=1)]
        assert confirmation_for(self.cluster, intent, yes=True, machine_output=True) is None
        self.cluster.managed_bindings.append(
            SimpleNamespace(resource_kind="peer_mtu", active=True, generation=1)
        )
        with self.assertRaises(ResourceReconcileError):
            confirmation_for(self.cluster, intent, yes=True, machine_output=True)

    def test_requires_interactive_terminal_and_does_not_allow_yes_or_machine_output(self):
        with patch("sys.stdin.isatty", return_value=True), patch("sys.stdout.isatty", return_value=True):
            assert confirmation_for(self.cluster, self.intent, yes=False, machine_output=False) is confirm_route
            for flags in (
                {"yes": True, "machine_output": False},
                {"yes": False, "machine_output": True},
                {"yes": False, "machine_output": False, "forget_unreachable": True},
            ):
                with self.assertRaises(ResourceReconcileError):
                    confirmation_for(self.cluster, self.intent, **flags)
        with patch("sys.stdin.isatty", return_value=False):
            with self.assertRaises(ResourceReconcileError):
                confirmation_for(self.cluster, self.intent, yes=False, machine_output=False)

    def test_retirement_requires_same_admission(self):
        self.cluster.managed_bindings["route"] = SimpleNamespace(
            resource_kind="peer_mtu", active=True, generation=1,
        )
        with self.assertRaises(ResourceReconcileError):
            confirmation_for(
                self.cluster, SimpleNamespace(peer_mtu=[]), yes=True, machine_output=False,
            )

    def test_confirmation_timeout_eof_wrong_word_and_interrupt(self):
        with (
            patch("sys.stdin", MagicMock()) as stdin,
            patch("meridian.commands.peer_mtu_confirmation.select.select") as select,
        ):
            stdin.isatty.return_value = True
            select.return_value = ([], [], [])
            assert not confirm_route("COMMIT", 5)
            stdin.readline.assert_not_called()
            select.return_value = ([stdin], [], [])
            for value in ("", "yes\n", "RETIRE\n", "COMMIT\n"):
                stdin.readline.return_value = value
                assert confirm_route("COMMIT", 5) is (value == "COMMIT\n")
            select.side_effect = KeyboardInterrupt
            assert not confirm_route("RETIRE", 5)
