"""Plan observation of peer MTU is read-only and requires positive ownership."""

from __future__ import annotations

import hashlib
import json
import shlex
import unittest
from dataclasses import replace
from subprocess import CompletedProcess
from unittest.mock import MagicMock, patch

from meridian.cluster import ManagedResourceBinding
from meridian.compiler.builder import PlanBuilder
from meridian.compiler.models import PeerMtuPayload, make_resource
from meridian.diagnostics.peer_route_review import review_peer_route
from meridian.diagnostics.peer_route_status import managed_route_owner
from meridian.reconciler.peer_mtu_candidate import PeerMtuApplyCandidate
from meridian.reconciler.peer_mtu_identity import peer_mtu_binding_payload, peer_mtu_logical_id, peer_mtu_remote_id
from meridian.reconciler.peer_mtu_observer import PeerMtuObserver
from meridian.reconciler.peer_route_journal import PeerRouteJournal
from meridian.reconciler.peer_route_worker_bundle import worker_bundle
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT
from meridian.reconciler.resources import (
    ResourceAction, ResourceReconcileError, UnresolvedResourceMutation, observation_converges, resource_idempotency_key,
)

SOURCE = "198.51.100.10"
PEER = "198.51.100.20"
BOOT = "11111111-1111-1111-1111-111111111111"
OWNER = managed_route_owner("fleet-one", "srv-exit", "srv-control")
BUNDLE = hashlib.sha256(worker_bundle()).hexdigest()
UNIT = hashlib.sha256(RESTORE_UNIT.encode()).hexdigest()


def snapshot(**changes) -> str:
    data = {
        "lookup": [{"dst": PEER, "gateway": "198.51.100.1", "dev": "eth0", "prefsrc": SOURCE}],
        "exact": [],
        "matching": [{"dst": "default", "gateway": "198.51.100.1", "dev": "eth0", "metric": 100}],
        "rules": [
            {"priority": 0, "src": "all", "table": "local"},
            {"priority": 32766, "src": "all", "table": "main"},
            {"priority": 32767, "src": "all", "table": "default"},
        ],
        "links": [{"ifname": "eth0", "mtu": 1500, "flags": ["UP", "LOWER_UP"]}],
    }
    data.update(changes)
    return "".join(f"@@ {key}\n{json.dumps(value)}\n" for key, value in data.items()) + "@@ done\n"


REVIEW = review_peer_route(snapshot(), PEER, 1450)
ROUTE = {
    "dst": PEER, "gateway": REVIEW.gateway, "dev": REVIEW.device, "prefsrc": SOURCE,
    "protocol": "static", "metric": REVIEW.metric, "flags": [],
    "metrics": [{"mtu": 1450, "advmss": 1410}],
}
INSTALLED = PeerRouteJournal(OWNER, BOOT, "prepared", REVIEW, "1" * 32, 100).record_add_success(BOOT)
COMMITTED = INSTALLED.commit(json.dumps([ROUTE]), BOOT)


def action(mtu=1450, fingerprint=REVIEW.fingerprint) -> ResourceAction:
    payload = PeerMtuPayload(
        server_ref="srv-exit", peer_server_ref="srv-control", source_address=SOURCE,
        peer_address=PEER, mtu=mtu, advmss=mtu - 40, review_fingerprint=fingerprint,
    )
    builder = PlanBuilder()
    logical_id = builder.add(peer_mtu_logical_id(payload), payload)
    resource = builder.resources[logical_id]
    plan_hash = "a" * 64
    return ResourceAction(
        resource=resource, generation=1, plan_hash=plan_hash, expected_hash=resource.desired_hash,
        idempotency_key=resource_idempotency_key(plan_hash=plan_hash, generation=1, resource=resource),
    )


REMOTE_ID = peer_mtu_remote_id("fleet-one", action().resource.payload)


def properties(enabled: bool) -> str:
    return (
        "LoadState=loaded\nFragmentPath=/etc/systemd/system/netmtu-restore@.service\n"
        "DropInPaths=\nActiveState=inactive\nJob=0\nNeedDaemonReload=no\n"
        f"UnitFileState={'enabled' if enabled else 'disabled'}\n"
    )


def evidence(record=None, routes=None, **changes) -> str:
    result = {
        "boot": BOOT, "record": record.encode().decode() if record else None,
        "routes": routes or [], "bundle": BUNDLE, "unit": UNIT,
        "restore": properties(record is not None),
    }
    result.update(changes)
    return json.dumps(result)


def observe(output, resource=None, *, route_snapshot=None, code=0, snapshot_code=0):
    conn = MagicMock()
    replies = [CompletedProcess([], code, output, "")]
    if route_snapshot is not None:
        replies.append(CompletedProcess([], snapshot_code, route_snapshot, ""))
    conn.run.side_effect = replies
    connect = MagicMock(return_value=conn)
    reviewed = resource if resource is not None else action()
    result = PeerMtuObserver("fleet-one", connect).observe(reviewed, None)
    connect.assert_called_once_with("srv-exit")
    assert "--restore-unit" in conn.run.call_args_list[0].args[0]
    if route_snapshot is not None:
        assert conn.run.call_count == 2
        assert "route get" in conn.run.call_args_list[1].args[0]
    else:
        assert conn.run.call_count == 1
    return result


class TestPeerMtuObserver(unittest.TestCase):
    def test_matching_owned_committed_route_converges(self):
        reviewed = action()
        assert [condition.kind for condition in reviewed.resource.postconditions] == ["exists"]
        assert observation_converges(reviewed, observe(evidence(COMMITTED, [ROUTE])))
        assert not observe(evidence(COMMITTED, [ROUTE], restore=properties(False))).satisfied_postconditions

    def test_committed_mtu_and_fingerprint_mismatch(self):
        for desired, detail in (
            (action(1400), "Observed MTU 1450"),
            (action(fingerprint="b" * 64), "fingerprint"),
        ):
            result = observe(evidence(COMMITTED, [ROUTE]), desired)
            assert not observation_converges(desired, result)
            assert detail in " ".join(result.mismatches)

    def test_unmanaged_fresh_review_is_pending_not_converged(self):
        result = observe(evidence(), route_snapshot=snapshot())
        assert not result.exists and not observation_converges(action(), result)
        assert "matches the requested fingerprint" in " ".join(result.mismatches)

    def test_unmanaged_without_worker(self):
        result = observe(evidence(bundle=None, unit=None, restore=None), route_snapshot=snapshot())
        assert not result.exists
        assert "Worker is not installed." in result.mismatches

    def test_stale_and_refused_review(self):
        for changed in (
            snapshot(matching=[{"dst": "default", "gateway": "198.51.100.1", "dev": "eth0", "metric": 200}]),
            snapshot(exact=[ROUTE]),
        ):
            result = observe(evidence(), route_snapshot=changed)
            assert not result.exists
            assert any("changed" in item or "refused" in item for item in result.mismatches)

    def test_conflict_is_not_adopted_or_re_reviewed(self):
        for data in (
            evidence(routes=[ROUTE]),
            evidence(replace(COMMITTED, owner_id="b" * 64), [ROUTE]),
            evidence(COMMITTED, [{**ROUTE, "metrics": [{"mtu": 1400, "advmss": 1360}]}]),
        ):
            result = observe(data)
            assert result.exists and not result.remote_id
            assert any("CONFLICT" in item for item in result.mismatches)

    def test_pending_drift_and_disabled_restore(self):
        for data in (
            evidence(INSTALLED, [ROUTE]),
            evidence(COMMITTED),
            evidence(COMMITTED, [ROUTE], restore=properties(False)),
            evidence(COMMITTED, [ROUTE], bundle="c" * 64),
            evidence(COMMITTED, boot="22222222-2222-2222-2222-222222222222"),
        ):
            assert not observation_converges(action(), observe(data))

    def test_missing_or_invalid_evidence_is_not_absence(self):
        for data in ("not json", evidence(restore=None), evidence(COMMITTED, [ROUTE], restore=None)):
            with self.assertRaises(ResourceReconcileError):
                observe(data)
        with self.assertRaises(ResourceReconcileError):
            observe("", code=255)
        with self.assertRaises(ResourceReconcileError):
            observe(evidence(), route_snapshot="bad snapshot")
        with self.assertRaises(ResourceReconcileError):
            observe(evidence(), route_snapshot="", snapshot_code=255)

class TestPeerMtuApplyCandidate(unittest.TestCase):
    def setUp(self):
        self.conn = MagicMock()
        self.connect = MagicMock(return_value=self.conn)
        self.confirm = MagicMock(return_value=True)
        self.candidate = PeerMtuApplyCandidate("fleet-one", self.connect, self.confirm)

    def replies(self, *outputs):
        self.conn.run.side_effect = [CompletedProcess([], 0, output, "") for output in outputs]

    def test_preflight_distinguishes_installed_worker_from_missing_worker(self):
        for data, step in (
            (evidence(), "stage"),
            (evidence(bundle=None, unit=None, restore=None), "install-worker"),
        ):
            self.replies(data, snapshot())
            inspected = self.candidate.observer.inspect(action(), None)
            assert inspected.next_step == step and not inspected.observation.exists

    def test_refuses_unsafe_preflight_without_calling_controller(self):
        cases = (
            (evidence(), snapshot(exact=[ROUTE])),
            (evidence(), snapshot(matching=[{"dst": "default", "gateway": "198.51.100.1",
                                             "dev": "eth0", "metric": 200}])),
            (evidence(bundle=None, unit=None, restore=None), snapshot(exact=[ROUTE])),
            (evidence(routes=[ROUTE]),),
            (evidence(INSTALLED, [ROUTE]),),
            (evidence(COMMITTED, [ROUTE], restore=properties(False)),),
            (evidence(COMMITTED, [ROUTE], bundle="c" * 64),),
            (evidence(COMMITTED, [ROUTE], restore=None),),
        )
        for replies in cases:
            self.replies(*replies)
            with patch("meridian.reconciler.peer_mtu_candidate.PeerRouteControl") as control:
                with self.assertRaises(ResourceReconcileError):
                    self.candidate.apply(action(), None)
                control.assert_not_called()
        self.confirm.assert_not_called()

    def test_wrong_binding_refuses_before_ssh(self):
        reviewed = action()
        foreign = ManagedResourceBinding(
            logical_id=reviewed.resource.logical_id, resource_kind="peer_mtu",
            server_ref="srv-exit", remote_id="b" * 64,
        )
        with self.assertRaises(ResourceReconcileError):
            self.candidate.apply(reviewed, foreign)
        self.connect.assert_not_called()

    def test_missing_journal_for_existing_binding_does_not_recreate(self):
        reviewed = action()
        binding = ManagedResourceBinding(
            logical_id=reviewed.resource.logical_id, resource_kind="peer_mtu",
            server_ref="srv-exit", remote_id=REMOTE_ID,
        )
        self.replies(evidence(), snapshot())
        with patch("meridian.reconciler.peer_mtu_candidate.PeerRouteControl") as control:
            with self.assertRaises(ResourceReconcileError):
                self.candidate.apply(reviewed, binding)
            control.assert_not_called()

    def test_already_committed_never_stages(self):
        self.replies(evidence(COMMITTED, [ROUTE]))
        with patch("meridian.reconciler.peer_mtu_candidate.PeerRouteControl") as control:
            assert self.candidate.apply(action(), None).remote_id == REMOTE_ID
            control.assert_not_called()
        self.confirm.assert_not_called()

    def test_candidate_does_not_attest_unverified_postcondition(self):
        from meridian.compiler.models import ResourcePostcondition

        original = action()
        resource = make_resource(
            original.resource.logical_id, original.resource.payload,
            postconditions=[ResourcePostcondition(kind="listening", target_ref=original.resource.logical_id)],
        )
        reviewed = ResourceAction(
            resource=resource, generation=original.generation, plan_hash=original.plan_hash,
            expected_hash=resource.desired_hash,
            idempotency_key=resource_idempotency_key(
                plan_hash=original.plan_hash, generation=original.generation, resource=resource,
            ),
        )
        self.replies(evidence(COMMITTED, [ROUTE]))
        with patch("meridian.reconciler.peer_mtu_candidate.PeerRouteControl") as control:
            with self.assertRaisesRegex(ResourceReconcileError, "postcondition 'listening' is unmet"):
                self.candidate.apply(reviewed, None)
            control.assert_not_called()
        self.confirm.assert_not_called()

    def test_apply_requires_confirmation_and_post_observation(self):
        self.replies(evidence(), snapshot(), evidence(COMMITTED, [ROUTE]))
        with patch("meridian.reconciler.peer_mtu_candidate.PeerRouteControl") as control:
            control.return_value.apply.return_value = True
            assert self.candidate.apply(action(), None).remote_id == REMOTE_ID
            control.return_value.apply.assert_called_once_with(1450, REVIEW.fingerprint, self.confirm)
            assert self.conn.run.call_count == 3

    def test_declined_or_ambiguous_operation_is_not_retried(self):
        for failure in (False, OSError("connection dropped")):
            self.replies(evidence(), snapshot())
            with patch("meridian.reconciler.peer_mtu_candidate.PeerRouteControl") as control:
                if isinstance(failure, Exception):
                    control.return_value.apply.side_effect = failure
                else:
                    control.return_value.apply.return_value = failure
                with self.assertRaises(ResourceReconcileError) as raised:
                    self.candidate.apply(action(), None)
                assert type(raised.exception) is UnresolvedResourceMutation
                control.return_value.apply.assert_called_once()

    def test_unverified_commit_never_returns_receipt(self):
        self.replies(evidence(), snapshot(), evidence(COMMITTED, [ROUTE], restore=properties(False)))
        with patch("meridian.reconciler.peer_mtu_candidate.PeerRouteControl") as control:
            control.return_value.apply.return_value = True
            with self.assertRaises(ResourceReconcileError):
                self.candidate.apply(action(), None)
            control.return_value.apply.assert_called_once()

    def test_install_then_stage_requires_fresh_matching_evidence(self):
        for recheck in (
            (evidence(), snapshot()),
            (evidence(), snapshot(exact=[ROUTE])),
            (evidence(routes=[ROUTE]),),
            (evidence(bundle=None, unit=None, restore=None), snapshot()),
            (evidence(restore=None),),
        ):
            self.replies(evidence(bundle=None, unit=None, restore=None), snapshot(), *recheck,
                         evidence(COMMITTED, [ROUTE]))
            with (
                patch("meridian.reconciler.peer_mtu_candidate.PeerMtuWorkerInstaller") as installer,
                patch("meridian.reconciler.peer_mtu_candidate.PeerRouteControl") as control,
            ):
                control.return_value.apply.return_value = True
                if recheck == (evidence(), snapshot()):
                    assert self.candidate.apply(action(), None).remote_id == REMOTE_ID
                    control.return_value.apply.assert_called_once_with(1450, REVIEW.fingerprint, self.confirm)
                else:
                    with self.assertRaises(ResourceReconcileError):
                        self.candidate.apply(action(), None)
                    control.assert_not_called()
                installer.assert_called_once_with(self.conn)
                installer.return_value.install.assert_called_once_with()

    def test_install_failure_never_stages(self):
        self.replies(evidence(bundle=None, unit=None, restore=None), snapshot())
        with (
            patch("meridian.reconciler.peer_mtu_candidate.PeerMtuWorkerInstaller") as installer,
            patch("meridian.reconciler.peer_mtu_candidate.PeerRouteControl") as control,
        ):
            installer.return_value.install.side_effect = ResourceReconcileError("incomplete installation")
            with self.assertRaises(ResourceReconcileError):
                self.candidate.apply(action(), None)
            control.assert_not_called()

    def test_real_controller_over_fake_ssh(self):
        # Include the real controller and its timer/commit checks, but never run SSH.
        for scenario in ("commit", "decline", "lost-commit"):
            record = None
            enabled = False
            mutations = []

            def run(command, *, timeout, sudo=True, retries=1):
                nonlocal record, enabled
                assert retries == 1
                argv = shlex.split(command)
                result = ""
                if argv[0] in ("python3", "/usr/bin/python3"):
                    result = evidence(record, [ROUTE] if record else [], restore=properties(enabled))
                elif "route get" in command:
                    assert not sudo
                    result = snapshot()
                elif argv[:2] == ["systemctl", "show"]:
                    result = properties(enabled)
                elif argv[:2] == ["systemctl", "is-active"]:
                    result = "active"
                elif argv[0] == "ping":
                    pass
                elif argv[0] == "systemd-run":
                    args = argv[argv.index("/usr/lib/netmtu/worker.zip") + 1:]
                    mutations.append(args[0])
                    if args[0] == "stage":
                        assert args[1:] == [PEER, SOURCE, "1450", REVIEW.fingerprint, OWNER]
                        record = INSTALLED
                    elif args[0] == "commit":
                        assert args[1:] == [PEER, OWNER, INSTALLED.attempt_id]
                        record = COMMITTED
                        if scenario == "lost-commit":
                            raise OSError("reply lost")
                    else:
                        raise AssertionError(args)
                elif argv[:2] == ["systemctl", "enable"]:
                    assert record == COMMITTED
                    mutations.append("enable")
                    enabled = True
                else:
                    raise AssertionError(argv)
                return CompletedProcess(argv, 0, result, "")

            self.conn.run.side_effect = run
            self.confirm.reset_mock()
            self.confirm.return_value = scenario != "decline"
            if scenario == "commit":
                assert self.candidate.apply(action(), None).remote_id == REMOTE_ID
                assert mutations == ["stage", "commit", "enable"]
                assert enabled
            else:
                with self.assertRaises(ResourceReconcileError):
                    self.candidate.apply(action(), None)
                assert mutations == (["stage"] if scenario == "decline" else ["stage", "commit"])
                assert not enabled
            assert self.confirm.call_count == 1
            assert self.confirm.call_args.args[0] == "COMMIT"
            assert 0 < self.confirm.call_args.args[1] <= 90


class TestPeerMtuRetirement(unittest.TestCase):
    def setUp(self):
        from meridian.reconciler.peer_mtu_retirement import PeerMtuRetirementObserver

        self.conn = MagicMock()
        self.connect = MagicMock(return_value=self.conn)
        self.observer = PeerMtuRetirementObserver("fleet-one", self.connect)
        self.binding = ManagedResourceBinding(
            logical_id=action().resource.logical_id, resource_kind="peer_mtu",
            server_ref="srv-exit", remote_id=REMOTE_ID,
        )

    def inspect(self, data, *, code=0):
        self.conn.run.return_value = CompletedProcess([], code, data, "")
        return self.observer.inspect(self.binding)

    def test_binding_roundtrip_and_source_only_connection(self):
        assert peer_mtu_binding_payload("fleet-one", self.binding) == action().resource.payload
        review = self.inspect(evidence(COMMITTED, [ROUTE]))
        assert review.state == "reviewed"
        assert review.restore == "enabled"
        assert review.journal == COMMITTED
        assert review.payload == action().resource.payload
        self.connect.assert_called_once_with("srv-exit")
        self.conn.run.assert_called_once()
        assert shlex.split(self.conn.run.call_args.args[0])[-2:] == [PEER, "--restore-unit"]

    def test_invalid_identity_refused_before_ssh(self):
        for binding in (
            replace(self.binding, remote_id=OWNER),
            replace(self.binding, remote_id=REMOTE_ID + " "),
            replace(self.binding, remote_id=REMOTE_ID.replace('"version":1', '"version":2')),
            replace(self.binding, remote_id=REMOTE_ID.replace('"advmss":1410', '"advmss":1400')),
            replace(self.binding, remote_id=REMOTE_ID.replace(PEER, SOURCE)),
            replace(self.binding, remote_id=REMOTE_ID.replace(PEER, "::1")),
            replace(self.binding, logical_id="peer-mtu:other"),
            replace(self.binding, server_ref="srv-other"),
            replace(self.binding, resource_kind="server_baseline"),
        ):
            with self.assertRaises(ResourceReconcileError):
                self.observer.inspect(binding)
        with self.assertRaises(ResourceReconcileError):
            peer_mtu_binding_payload("other-fleet", self.binding)
        self.connect.assert_not_called()

    def test_absence_requires_verified_disabled_restore(self):
        review = self.inspect(evidence())
        assert review.state == "absent" and review.journal is None
        for data in (
            evidence(restore=properties(True)),
            evidence(restore=None),
            evidence(bundle=None, unit=None, restore=None),
            evidence(routes=[ROUTE]),
        ):
            with self.assertRaises(ResourceReconcileError):
                self.inspect(data)

    def test_conflicts_pending_and_changed_review_refused(self):
        for data in (
            evidence(replace(COMMITTED, owner_id="b" * 64), [ROUTE]),
            evidence(COMMITTED, [{**ROUTE, "metric": 42}]),
            evidence(INSTALLED, [ROUTE]),
            evidence(COMMITTED, [ROUTE], bundle="c" * 64),
            evidence(COMMITTED, [ROUTE], restore=None),
            evidence(COMMITTED, [ROUTE], restore=properties(True).replace("DropInPaths=", "DropInPaths=/other")),
        ):
            with self.assertRaises(ResourceReconcileError):
                self.inspect(data)
        old = self.binding
        self.binding = replace(old, remote_id=peer_mtu_remote_id("fleet-one", action(1400).resource.payload))
        with self.assertRaisesRegex(ResourceReconcileError, "MTU, MSS or review"):
            self.inspect(evidence(COMMITTED, [ROUTE]))
        self.binding = replace(old, remote_id=peer_mtu_remote_id(
            "fleet-one", action(fingerprint="b" * 64).resource.payload
        ))
        with self.assertRaisesRegex(ResourceReconcileError, "MTU, MSS or review"):
            self.inspect(evidence(COMMITTED, [ROUTE]))

    def test_evidence_pins_attempt_boot_unit_and_route_state(self):
        base = self.inspect(evidence(COMMITTED, [ROUTE]))
        for data in (
            evidence(replace(COMMITTED, attempt_id="2" * 32), [ROUTE]),
            evidence(COMMITTED, [ROUTE], restore=properties(False)),
            evidence(COMMITTED),
            evidence(COMMITTED, boot="22222222-2222-2222-2222-222222222222"),
            evidence(COMMITTED.begin_retirement(), [ROUTE], restore=properties(False)),
        ):
            review = self.inspect(data)
            assert review.state == "reviewed" and review.evidence_hash != base.evidence_hash
        assert self.inspect(evidence(COMMITTED, [ROUTE])).evidence_hash == base.evidence_hash

    def test_unavailable_or_invalid_evidence_is_never_absent(self):
        for data, code in (("", 255), ("not JSON", 0), ("{}", 0)):
            with self.assertRaises(ResourceReconcileError):
                self.inspect(data, code=code)
        self.conn.run.side_effect = OSError("SSH unavailable")
        with self.assertRaisesRegex(ResourceReconcileError, "evidence unavailable"):
            self.observer.inspect(self.binding)


    def test_matching_receipt_is_durable_but_drift_has_no_identity(self):
        assert observe(evidence(COMMITTED, [ROUTE])).remote_id == REMOTE_ID
        assert not observe(evidence(COMMITTED, [ROUTE]), action(1400)).remote_id


class TestPeerMtuRetirementCandidate(unittest.TestCase):
    def setUp(self):
        from meridian.reconciler.peer_mtu_retirement import PeerMtuRetirementCandidate

        self.conn = MagicMock()
        self.connect = MagicMock(return_value=self.conn)
        self.confirm = MagicMock(return_value=True)
        self.candidate = PeerMtuRetirementCandidate("fleet-one", self.connect, self.confirm)
        self.binding = ManagedResourceBinding(
            logical_id=action().resource.logical_id, resource_kind="peer_mtu",
            server_ref="srv-exit", remote_id=REMOTE_ID,
        )

    def replies(self, *data):
        self.conn.run.side_effect = [CompletedProcess([], 0, item, "") for item in data]

    def test_absent_or_declined_never_mutates(self):
        self.replies(evidence())
        self.candidate.retire(self.binding)
        self.confirm.assert_not_called()
        self.confirm.return_value = False
        self.replies(evidence(COMMITTED, [ROUTE]))
        with self.assertRaises(ResourceReconcileError):
            self.candidate.retire(self.binding)
        assert self.conn.run.call_count == 2

    def test_confirmed_once_and_verified_after(self):
        from meridian.compiler.models import canonical_hash
        from meridian.reconciler.peer_mtu_retirement_worker import REMOTE_RETIRE

        before = evidence(COMMITTED, [ROUTE])
        self.replies(before, "", evidence())
        self.candidate.retire(self.binding)
        self.confirm.assert_called_once_with("RETIRE", 90)
        command = self.conn.run.call_args_list[1]
        args = shlex.split(command.args[0])
        assert args[:2] == ["systemd-run", "--wait"]
        assert args[-9:] == [REMOTE_RETIRE, PEER, SOURCE, "1450", OWNER, REVIEW.fingerprint,
                             canonical_hash(json.loads(before)), BUNDLE, UNIT]
        assert command.kwargs["retries"] == 1
        assert self.conn.run.call_count == 3

    def test_late_confirmation_or_lost_result_never_retries(self):
        before = evidence(COMMITTED, [ROUTE])
        self.replies(before)
        with patch("meridian.reconciler.peer_mtu_retirement.time.monotonic", side_effect=[0, 91]):
            with self.assertRaises(ResourceReconcileError):
                self.candidate.retire(self.binding)
        assert self.conn.run.call_count == 1
        self.conn.run.reset_mock()
        self.conn.run.side_effect = [CompletedProcess([], 0, before, ""), OSError("lost result")]
        with self.assertRaisesRegex(ResourceReconcileError, "inspect before retrying"):
            self.candidate.retire(self.binding)
        assert self.conn.run.call_count == 2

    def test_success_exit_not_enough_if_route_remains(self):
        before = evidence(COMMITTED, [ROUTE])
        self.replies(before, "", before)
        with self.assertRaises(ResourceReconcileError):
            self.candidate.retire(self.binding)


class TestDetachedRetirementGuard(unittest.TestCase):
    def setUp(self):
        from meridian.diagnostics.peer_route_status import REMOTE_EVIDENCE
        from meridian.reconciler.peer_mtu_retirement_worker import RETIRE_GUARD, REMOTE_RETIRE

        compile(REMOTE_RETIRE, "<retirement>", "exec")
        self.scope = {}
        exec(REMOTE_EVIDENCE + RETIRE_GUARD, self.scope)
        self.collect = MagicMock()
        self.run = MagicMock()
        self.scope["collect_evidence"] = self.collect
        self.scope["subprocess"] = MagicMock(run=self.run)
        self.journal = MagicMock(peer=PEER)
        self.journal.load.return_value = COMMITTED
        self.retire = MagicMock(side_effect=lambda *_: setattr(self.journal.load, "return_value", None))

    def invoke(self, approved=None):
        from meridian.compiler.models import canonical_hash

        self.scope["retire_reviewed"](
            self.journal, OWNER, SOURCE, 1450, REVIEW.fingerprint,
            canonical_hash(json.loads(approved or evidence(COMMITTED, [ROUTE]))), BUNDLE, UNIT, self.retire,
        )

    def set_evidence(self, *items):
        self.collect.side_effect = [json.loads(item) for item in items]

    def test_disable_then_retire_and_verify(self):
        self.set_evidence(evidence(COMMITTED, [ROUTE]), evidence(COMMITTED, [ROUTE], restore=properties(False)),
                          evidence())
        self.invoke()
        assert self.run.call_args.args[0] == ["systemctl", "disable", f"netmtu-restore@{PEER}.service"]
        self.retire.assert_called_once_with(self.journal, OWNER)
        assert self.collect.call_count == 3

    def test_stale_any_evidence_never_disables_or_deletes(self):
        for changed in (
            evidence(replace(COMMITTED, attempt_id="2" * 32), [ROUTE]),
            evidence(COMMITTED, [ROUTE], restore=properties(False)),
            evidence(COMMITTED, boot="22222222-2222-2222-2222-222222222222"),
            evidence(COMMITTED, [{**ROUTE, "metric": 42}]),
            evidence(COMMITTED, [ROUTE], bundle="c" * 64),
        ):
            self.set_evidence(changed)
            with self.assertRaises(ValueError):
                self.invoke()
        self.run.assert_not_called()
        self.retire.assert_not_called()

    def test_matching_hash_still_requires_owned_record_and_unit(self):
        for record, data in (
            (INSTALLED, evidence(INSTALLED, [ROUTE])),
            (COMMITTED, evidence(COMMITTED, [{**ROUTE, "metric": 42}])),
            (COMMITTED, evidence(COMMITTED, [ROUTE], restore=None)),
            (replace(COMMITTED, owner_id="b" * 64), evidence(replace(COMMITTED, owner_id="b" * 64), [ROUTE])),
        ):
            self.journal.load.return_value = record
            self.set_evidence(data)
            with self.assertRaises(ValueError):
                self.invoke(data)
        self.run.assert_not_called()
        self.retire.assert_not_called()

    def test_disable_unverified_or_route_changed_no_delete(self):
        for changed in (
            evidence(COMMITTED, [ROUTE]),
            evidence(COMMITTED, [{**ROUTE, "metric": 42}], restore=properties(False)),
            evidence(COMMITTED, [ROUTE], restore=properties(False).replace("Job=0", "Job=23")),
        ):
            self.set_evidence(evidence(COMMITTED, [ROUTE]), changed)
            with self.assertRaises(ValueError):
                self.invoke()
        self.retire.assert_not_called()

    def test_already_disabled_can_finish_without_systemctl_mutation(self):
        before = evidence(COMMITTED.begin_retirement(), [ROUTE], restore=properties(False))
        self.journal.load.return_value = COMMITTED.begin_retirement()
        self.set_evidence(before, before, evidence())
        self.invoke(before)
        self.run.assert_not_called()
        self.retire.assert_called_once()

    def test_real_journal_and_worker_under_shared_lock(self):
        import fcntl
        import os
        import tempfile
        from pathlib import Path

        from meridian.compiler.models import canonical_hash
        from meridian.reconciler import peer_route_worker as worker
        from meridian.reconciler.peer_route_journal import locked_peer_journal

        with tempfile.TemporaryDirectory() as temp:
            state, locks = Path(temp) / "state", Path(temp) / "locks"
            state.mkdir(mode=0o700)
            locks.mkdir(mode=0o700)
            with locked_peer_journal(state, locks, PEER, uid=os.geteuid()) as journal:
                prepared = replace(INSTALLED, phase="prepared")
                journal.save(prepared, expected=None)
                journal.save(INSTALLED, expected=prepared)
                journal.save(COMMITTED, expected=INSTALLED)
                enabled, routes, events = True, [ROUTE], []

                def collect(peer, include_restore):
                    assert peer == PEER and include_restore
                    # Another worker cannot take the same lock while reviewing or deleting.
                    with (locks / peer).open("rb") as other:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return json.loads(evidence(journal.load(), routes, restore=properties(enabled)))

                def disable(*args, **kwargs):
                    nonlocal enabled
                    assert journal.load() == COMMITTED
                    events.append("disable")
                    enabled = False

                def delete(argv):
                    assert not enabled and journal.load().phase == "retiring"
                    assert argv[:4] == ("ip", "-4", "route", "del")
                    events.append("delete")
                    routes.clear()
                    return ""

                self.scope["collect_evidence"] = collect
                self.run.side_effect = disable
                approved = canonical_hash(collect(PEER, True))
                with (patch.object(worker, "boot_id", return_value=BOOT),
                      patch.object(worker, "exact_routes", side_effect=lambda _: json.dumps(routes)),
                      patch.object(worker, "checked", side_effect=delete)):
                    self.scope["retire_reviewed"](
                        journal, OWNER, SOURCE, 1450, REVIEW.fingerprint, approved, BUNDLE, UNIT, worker.retire
                    )
                assert journal.load() is None and not routes and not enabled
                assert events == ["disable", "delete"]


class TestPeerMtuLifecycle(unittest.TestCase):
    def setUp(self):
        from meridian.cluster import ClusterConfig
        from meridian.reconciler.peer_mtu_lifecycle import PeerMtuLifecycleCandidate

        self.conn = MagicMock()
        self.connect = MagicMock(return_value=self.conn)
        self.confirm = MagicMock(return_value=True)
        self.lifecycle = PeerMtuLifecycleCandidate(
            "fleet-one", self.connect, {"srv-exit": SOURCE, "srv-control": PEER}, self.confirm
        )
        self.cluster = ClusterConfig(fleet_id="fleet-one", active_generation=1)

    def plan(self, *actions):
        from meridian.compiler.models import (
            COMPILER_VERSION, DeploymentContract, DeploymentTarget, ResourcePlan, compute_plan_hash,
        )

        contract = DeploymentContract(
            server_targets={
                "srv-exit": DeploymentTarget(host=SOURCE, port=22, user="root"),
                "srv-control": DeploymentTarget(host=PEER, port=22, user="root"),
            },
            runtime_pins={"test": "v1"}, renderer_contract="test",
        )
        resources = [item.resource for item in actions]
        digest = compute_plan_hash(
            compiler_version=COMPILER_VERSION, intent_hash="a" * 64, resources=resources,
            deployment_contract=contract,
        )
        return ResourcePlan(intent_hash="a" * 64, plan_hash=digest, resources=resources, deployment_contract=contract)

    def bind(self):
        binding = ManagedResourceBinding(
            logical_id=action().resource.logical_id, resource_kind="peer_mtu",
            server_ref="srv-exit", remote_id=REMOTE_ID, active=True, generation=1,
        )
        self.cluster.managed_bindings[binding.logical_id + "@1"] = binding
        return binding

    def replies(self, *data):
        self.conn.run.side_effect = [CompletedProcess([], 0, item, "") for item in data]

    def test_preflight_new_and_retiring_routes_read_only(self):
        self.replies(evidence(), snapshot())
        preview = self.lifecycle.preflight(self.plan(action()), self.cluster)
        assert preview.desired == ((action().resource.logical_id, "stage"),)
        assert not preview.retiring and not self.cluster.managed_bindings
        self.bind()
        del self.lifecycle.addresses["srv-control"]
        self.replies(evidence(COMMITTED, [ROUTE]))
        preview = self.lifecycle.preflight(self.plan(), self.cluster)
        assert preview.retiring == ((action().resource.logical_id, "reviewed"),)
        assert not preview.desired and not self.cluster.action_checkpoints
        self.confirm.assert_not_called()

    def test_old_binding_survives_generation_and_lost_journal_refuses(self):
        self.bind()
        self.replies(evidence(), snapshot())
        with self.assertRaisesRegex(ResourceReconcileError, "Saved binding has no remote ownership"):
            self.lifecycle.preflight(self.plan(action()), self.cluster)
        self.replies(evidence(COMMITTED, [ROUTE]))
        result = self.lifecycle.preflight(self.plan(action()), self.cluster)
        assert result.desired[0][1] == "already-committed"
        self.confirm.assert_not_called()

    def test_replacement_or_moved_ssh_target_refused_before_ssh(self):
        self.bind()
        with self.assertRaisesRegex(ResourceReconcileError, "retire first"):
            self.lifecycle.preflight(self.plan(action(1400)), self.cluster)
        self.lifecycle.addresses["srv-exit"] = PEER
        with self.assertRaisesRegex(ResourceReconcileError, "SSH target"):
            self.lifecycle.preflight(self.plan(), self.cluster)
        self.connect.assert_not_called()

    def test_default_executor_still_refuses_even_with_candidate(self):
        from meridian.reconciler.resource_executor import execute_resource_plan

        save, fence = MagicMock(), MagicMock()
        with self.assertRaisesRegex(ResourceReconcileError, "preview-only"):
            execute_resource_plan(self.plan(action()), self.cluster, {"peer_mtu": self.lifecycle},
                                  persist=save, fence=fence)
        save.assert_not_called()
        assert not fence.mock_calls
        self.connect.assert_not_called()

    def test_unknown_checkpoint_blocks_new_plan_never_replays(self):
        from datetime import UTC, datetime

        from meridian.reconciler.resource_executor import _execute_action, refuse_unresolved_pending_plan

        reviewed = action()
        self.cluster.pending_generation = reviewed.generation
        self.cluster.pending_plan_hash = reviewed.plan_hash
        driver, persist = MagicMock(), MagicMock()
        driver.observe.return_value = observe(evidence(), route_snapshot=snapshot())
        driver.apply.side_effect = UnresolvedResourceMutation("lost commit")
        result = _execute_action(
            reviewed, driver, self.cluster, persist, lambda: datetime.now(UTC),
            max_unknown_attempts=3, after_apply=None,
        )
        assert result.status == "unknown" and result.changed
        assert self.cluster.action_checkpoints[reviewed.idempotency_key].status == "unknown"
        driver.apply.assert_called_once()
        driver.observe.assert_called_once()
        with self.assertRaisesRegex(ResourceReconcileError, "unresolved"):
            refuse_unresolved_pending_plan(self.plan(action(1400)), self.cluster)

    def test_old_binding_not_active_in_new_generation_until_commit(self):
        from datetime import UTC, datetime
        from meridian.reconciler.resource_executor import _execute_action
        from meridian.reconciler.resources import build_resource_actions

        old = self.bind()
        reviewed = build_resource_actions(self.plan(action()), 2)[0]
        driver = MagicMock()
        driver.observe.return_value = observe(evidence(COMMITTED, [ROUTE]))
        result = _execute_action(
            reviewed, driver, self.cluster, MagicMock(), lambda: datetime.now(UTC),
            max_unknown_attempts=2, after_apply=None,
        )
        assert result.succeeded and old.active
        driver.observe.assert_called_once_with(reviewed, old)
        assert not self.cluster.managed_bindings[old.logical_id + "@2"].active
        driver.apply.assert_not_called()

    def test_unverified_post_apply_checkpoint_stays_unknown(self):
        from datetime import UTC, datetime
        from meridian.reconciler.resource_executor import _execute_action
        from meridian.reconciler.resources import ResourceApplyReceipt

        reviewed = action()
        driver = MagicMock()
        driver.observe.side_effect = [
            observe(evidence(), route_snapshot=snapshot()),
            observe(evidence(COMMITTED, [ROUTE], restore=properties(False))),
        ]
        driver.apply.return_value = ResourceApplyReceipt(remote_id=REMOTE_ID)
        result = _execute_action(
            reviewed, driver, self.cluster, MagicMock(), lambda: datetime.now(UTC),
            max_unknown_attempts=3, after_apply=None,
        )
        assert result.status == "unknown" and self.cluster.action_checkpoints[reviewed.idempotency_key].status == "unknown"
        driver.apply.assert_called_once()

    def test_default_executor_refuses_retiring_binding_before_fence(self):
        from meridian.reconciler.resource_executor import execute_resource_plan

        self.bind()
        save, fence = MagicMock(), MagicMock()
        with self.assertRaises(ResourceReconcileError):
            execute_resource_plan(self.plan(), self.cluster, {"peer_mtu": self.lifecycle}, persist=save, fence=fence)
        save.assert_not_called()
        assert not fence.mock_calls
        self.connect.assert_not_called()

    def test_interactive_executor_commits_and_retires_with_fence(self):
        from meridian.reconciler.resource_executor import execute_resource_plan
        from meridian.reconciler.resources import ResourceApplyReceipt

        fence, save = MagicMock(), MagicMock()
        fence.acquire.return_value = self.cluster.fleet_id
        # Fresh preflight + action observation, then a separately verified commit.
        self.replies(evidence(), snapshot(), evidence(), snapshot(), evidence(COMMITTED, [ROUTE]))
        with patch.object(self.lifecycle.apply_candidate, "apply", return_value=ResourceApplyReceipt(
            remote_id=REMOTE_ID
        )) as apply:
            result = execute_resource_plan(
                self.plan(action()), self.cluster, {}, persist=save, fence=fence, peer_mtu=self.lifecycle,
            )
        assert result.all_succeeded and self.cluster.active_generation == 2
        apply.assert_called_once()
        assert any(binding.active and binding.remote_id == REMOTE_ID
                   for binding in self.cluster.managed_bindings.values())
        fence.commit.assert_called_once()
        fence.release.assert_called_once()

        # Retirement has its own fresh evidence and confirmation; simulate only
        # the detached worker transport, never a real route.
        fence.reset_mock()
        self.replies(evidence(COMMITTED, [ROUTE]), evidence(COMMITTED, [ROUTE]), "", evidence())
        result = execute_resource_plan(
            self.plan(), self.cluster, {}, persist=save, fence=fence, peer_mtu=self.lifecycle,
        )
        assert result.all_succeeded and self.cluster.active_generation == 3
        assert result.retired == [action().resource.logical_id]
        self.confirm.assert_called_once_with("RETIRE", 90)
        assert not any(binding.active for binding in self.cluster.managed_bindings.values())
        fence.commit.assert_called_once()

    def test_resume_committed_pending_generation_without_restage(self):
        from meridian.cluster import ActionCheckpoint
        from meridian.reconciler.resource_executor import execute_resource_plan
        from meridian.reconciler.resources import build_resource_actions

        plan = self.plan(action())
        reviewed, = build_resource_actions(plan, 2)
        self.cluster.pending_generation = 2
        self.cluster.pending_plan_hash = plan.plan_hash
        self.cluster.action_checkpoints[reviewed.idempotency_key] = ActionCheckpoint(
            idempotency_key=reviewed.idempotency_key, resource_id=reviewed.resource.logical_id,
            expected_hash=reviewed.expected_hash, generation=2, status="failed", attempts=1,
            last_error="Peer MTU stage refused",
        )
        fence, save = MagicMock(), MagicMock()
        fence.acquire.return_value = self.cluster.fleet_id
        # Preflight and apply's independent observation both see the fully
        # committed route. No stage, confirmation or SSH mutation is allowed.
        self.replies(evidence(COMMITTED, [ROUTE]), evidence(COMMITTED, [ROUTE]))
        with patch.object(self.lifecycle.apply_candidate, "apply") as apply:
            result = execute_resource_plan(
                plan, self.cluster, {}, persist=save, fence=fence,
                peer_mtu=self.lifecycle, peer_mtu_only=True,
            )
            apply.assert_not_called()
        assert result.all_succeeded and not result.changed
        assert self.cluster.active_generation == 2
        assert self.cluster.active_plan_hash == plan.plan_hash
        assert self.cluster.pending_generation == 0 and not self.cluster.pending_plan_hash
        checkpoint = self.cluster.action_checkpoints[reviewed.idempotency_key]
        assert checkpoint.status == "succeeded" and not checkpoint.last_error
        assert checkpoint.attempts == 1
        assert self.cluster.managed_bindings[reviewed.resource.logical_id + "@2"].active
        assert self.conn.run.call_count == 2
        self.confirm.assert_not_called()
        fence.commit.assert_called_once_with(2, plan.plan_hash)

    def test_interactive_preflight_failure_never_acquires_or_saves(self):
        from meridian.reconciler.resource_executor import execute_resource_plan

        fence, save = MagicMock(), MagicMock()
        self.replies(evidence(COMMITTED, [ROUTE], restore=properties(False)))
        with self.assertRaisesRegex(ResourceReconcileError, "preflight refused"):
            execute_resource_plan(
                self.plan(action()), self.cluster, {}, persist=save, fence=fence, peer_mtu=self.lifecycle,
            )
        save.assert_not_called()
        assert not fence.mock_calls
        self.confirm.assert_not_called()

    def test_interactive_requires_fence_and_matching_identity(self):
        from meridian.reconciler.resource_executor import execute_resource_plan

        fence, save = MagicMock(), MagicMock()
        with self.assertRaisesRegex(ResourceReconcileError, "requires the control"):
            execute_resource_plan(self.plan(action()), self.cluster, {}, persist=save, peer_mtu=self.lifecycle)
        self.connect.assert_not_called()
        save.assert_not_called()
        fence.acquire.return_value = "foreign"
        self.replies(evidence(), snapshot())
        with self.assertRaisesRegex(ResourceReconcileError, "identity changed"):
            execute_resource_plan(
                self.plan(action()), self.cluster, {}, persist=save, fence=fence, peer_mtu=self.lifecycle,
            )
        fence.release.assert_called_once()
        save.assert_not_called()
        self.confirm.assert_not_called()



    def test_browser_mtu_only_rechecks_unrelated_resource_without_repair(self):
        from meridian.compiler.models import ServerBaselinePayload
        from meridian.reconciler.resource_executor import execute_resource_plan
        from meridian.reconciler.resources import ResourceObservation

        payload = ServerBaselinePayload(server_ref="srv-exit")
        baseline = make_resource("baseline:srv-exit", payload)
        reviewed = self.plan(action(), MagicMock(resource=baseline))
        self.replies(evidence(), snapshot())
        fence, driver, save = MagicMock(), MagicMock(), MagicMock()
        fence.acquire.return_value = self.cluster.fleet_id
        driver.observe.return_value = ResourceObservation(exists=False)
        result = execute_resource_plan(
            reviewed, self.cluster, {"server_baseline": driver},
            fence=fence, persist=save, peer_mtu=self.lifecycle, peer_mtu_only=True,
        )
        assert not result.all_succeeded
        assert result.results[0].action.resource.logical_id == baseline.logical_id
        assert "MTU-only apply" in result.results[0].error
        driver.apply.assert_not_called()
        self.confirm.assert_not_called()
        fence.commit.assert_not_called()
