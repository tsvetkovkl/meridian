"""The explicit upgrade stages only Netmon artifacts, never re-enrolls, and restores on known failure."""

import hashlib
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from meridian.control_artifacts import AgentBinary
from meridian.reconciler import relay_monitor_upgrade as admission
from meridian.reconciler import relay_monitor_upgrade_apply as upgrade
from meridian.reconciler.resources import ResourceReconcileError, UnknownResourceOutcome
from meridian.ssh import CommandResult

OLD = b"installed monitor"
NEW = b"reviewed new monitor"
OLD_SHA = hashlib.sha256(OLD).hexdigest()
NEW_SHA = hashlib.sha256(NEW).hexdigest()
UNIT = "netfwd-0123456789abcdef.service"
PREVIEW = admission.RelayMonitorUpgradePreview(
    "relay", "hostmon-0123456789abcdef01234567", 3, "x86_64", "0.2.20+old",
    OLD_SHA, "0.2.21+new", NEW_SHA, (UNIT,),
)


def _result(code: int = 0, stdout: str = "") -> CommandResult:
    return CommandResult(args=[], returncode=code, stdout=stdout)


def _fixture(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    cluster, client, conn = Mock(), Mock(), Mock()
    files = {
        admission.MONITOR_BINARY: OLD,
        admission.MONITOR_UNIT_PATH: admission.render_monitor_unit().encode(),
    }
    state = SimpleNamespace(
        running=OLD, restarts=0, time=0.0, fail_check=False, restart_code=0,
        fail_restore_report=False, lose_report=False,
    )
    monkeypatch.setattr(admission, "preview_relay_monitor_upgrade", Mock(return_value=PREVIEW))
    monkeypatch.setattr(admission, "reviewed_relay_topology", Mock(return_value=(
        PREVIEW.node_id, PREVIEW.revision, PREVIEW.realm_units,
    )))
    monkeypatch.setattr(admission, "_root_file", Mock())
    monkeypatch.setattr(admission, "_realm_evidence", Mock())
    monkeypatch.setattr(admission, "_self_check", Mock())
    monkeypatch.setattr(admission, "_pid", lambda _conn: "456")
    monkeypatch.setattr(upgrade, "agent_binary", lambda _arch: AgentBinary(NEW, NEW_SHA, PREVIEW.target_version))
    monkeypatch.setattr(upgrade, "REPORT_TIMEOUT", 4.0)

    def digest(_conn: Mock, path: str) -> str:
        data = state.running if path == "/proc/456/exe" else files[path]
        return hashlib.sha256(data).hexdigest()

    monkeypatch.setattr(admission, "_digest", digest)

    def read(_conn: Mock, command: str, _what: str) -> str:
        if command.startswith("test -d "):
            return "0:0:755"
        if command.startswith("runuser -u netmon -- cat "):
            return files[admission.REALM_CONFIG].decode().strip()
        if command.startswith("systemctl show -p MainPID"):
            return "456"
        if command.startswith("systemctl show --all -p FragmentPath"):
            return f"FragmentPath={admission.MONITOR_UNIT_PATH}\nDropInPaths=\nNeedDaemonReload=no"
        raise AssertionError(command)

    monkeypatch.setattr(admission, "_read", read)

    def run(command: str, **_kwargs: object) -> CommandResult:
        if command.startswith("mkdir ") or command == (
            f"test ! -e {admission.STAGED_BINARY} && test ! -L {admission.STAGED_BINARY}"
        ):
            return _result()
        if "cp /proc/456/exe " in command:
            files[admission.PREVIOUS_BINARY + ".tmp"] = state.running
        elif f"mv -T {admission.PREVIOUS_BINARY}.tmp " in command:
            files[admission.PREVIOUS_BINARY] = files.pop(admission.PREVIOUS_BINARY + ".tmp")
        elif command == f"mv -T {admission.STAGED_BINARY} {admission.MONITOR_BINARY}":
            files[admission.MONITOR_BINARY] = files.pop(admission.STAGED_BINARY)
        elif f"cp {admission.PREVIOUS_BINARY} {admission.ROLLBACK_BINARY}" in command:
            files[admission.ROLLBACK_BINARY] = files[admission.PREVIOUS_BINARY]
        elif command == f"mv -T {admission.ROLLBACK_BINARY} {admission.MONITOR_BINARY}":
            files[admission.MONITOR_BINARY] = files.pop(admission.ROLLBACK_BINARY)
        elif command == f"systemctl restart {admission.MONITOR_UNIT}":
            state.restarts += 1
            state.running = files[admission.MONITOR_BINARY]
            if state.restarts == 1 and state.restart_code:
                return _result(state.restart_code)
        else:
            raise AssertionError(command)
        return _result()

    def put_text(path: str, data: str, **_kwargs: object) -> CommandResult:
        files[path] = data.encode()
        return _result()

    def put_bytes(path: str, data: bytes, **_kwargs: object) -> CommandResult:
        files[path] = data
        return _result()

    def node(_node_id: str) -> SimpleNamespace | None:
        if state.lose_report and state.restarts:
            raise ResourceReconcileError("observation unavailable")
        new = state.running == NEW
        version = PREVIEW.target_version if new else PREVIEW.current_version
        observed = (
            "before" if not state.restarts or (state.restarts > 1 and state.fail_restore_report)
            else f"report-{state.restarts}"
        )
        if state.restarts > 1 and state.fail_restore_report:
            return None
        checks = [SimpleNamespace(name="realm-processes", status="warn" if state.fail_check else "pass")] if new else []
        return SimpleNamespace(
            node_id=PREVIEW.node_id, revision=None, spec_sha256=None, applied=None, reported=None,
            failed=[], capacity=SimpleNamespace(status="current"), agent_version=version,
            runtime_available=lambda: True,
            runtime=SimpleNamespace(
                observed_at=observed, versions=SimpleNamespace(agent=version, xray=None),
                health=SimpleNamespace(checks=checks),
            ),
        )

    def sleep(seconds: float) -> None:
        state.time += seconds

    conn.run.side_effect = run
    conn.put_text.side_effect = put_text
    conn.put_bytes.side_effect = put_bytes
    client.node.side_effect = node
    return SimpleNamespace(
        cluster=cluster, client=client, conn=conn, files=files, state=state,
        execute=lambda reviewed=PREVIEW: upgrade.upgrade_relay_monitor(
            cluster, client, conn, reviewed, sleep=sleep, clock=lambda: state.time,
        ),
    )


def test_upgrade_only_restarts_monitor_and_keeps_old_image(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    result = env.execute()
    assert result.agent_version == PREVIEW.target_version and result.realm_process_status == "pass"
    assert env.files[admission.MONITOR_BINARY] == NEW
    assert env.files[admission.PREVIOUS_BINARY] == OLD
    assert env.files[admission.REALM_CONFIG] == (UNIT + "\n").encode()
    assert env.state.restarts == 1
    assert [call.args[0] for call in env.conn.put_bytes.call_args_list] == [admission.STAGED_BINARY]
    assert [call.args[0] for call in env.conn.put_text.call_args_list] == [admission.REALM_CONFIG]
    commands = [call.args[0] for call in env.conn.run.call_args_list]
    assert [command for command in commands if "restart" in command] == ["systemctl restart netmon.service"]
    assert not any("netfwd" in command or "netcore" in command for command in commands)
    admission._self_check.assert_called_once_with(
        env.conn, admission.STAGED_BINARY, PREVIEW.node_id, PREVIEW.target_version,
    )
    env.client.grant_enrollment.assert_not_called()
    env.client.grant_host_monitor_enrollment.assert_not_called()
    env.client.put_node.assert_not_called()


def test_changed_preflight_never_writes(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    with pytest.raises(ResourceReconcileError, match="preflight changed"):
        env.execute(replace(PREVIEW, revision=4))
    env.conn.run.assert_not_called()
    env.conn.put_bytes.assert_not_called()


def test_failed_staging_never_restarts(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    env.conn.put_bytes.side_effect = lambda *_args, **_kwargs: _result(1)
    with pytest.raises(ResourceReconcileError, match="stage monitor binary"):
        env.execute()
    assert env.state.restarts == 0 and env.files[admission.MONITOR_BINARY] == OLD


@pytest.mark.parametrize("restart_error", [0, 1])
def test_known_readiness_failure_rolls_back(monkeypatch: pytest.MonkeyPatch, restart_error: int) -> None:
    env = _fixture(monkeypatch)
    env.state.fail_check = True
    env.state.restart_code = restart_error
    with pytest.raises(ResourceReconcileError, match="previous monitor restored and reporting"):
        env.execute()
    assert env.state.restarts == 2 and env.files[admission.MONITOR_BINARY] == OLD
    assert env.files[admission.PREVIOUS_BINARY] == OLD


def test_unknown_restart_does_not_blindly_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    env.state.restart_code = 255
    with pytest.raises(UnknownResourceOutcome, match="restart outcome unknown"):
        env.execute()
    assert env.state.restarts == 1 and env.files[admission.PREVIOUS_BINARY] == OLD
    assert env.files[admission.MONITOR_BINARY] == NEW


def test_unknown_report_does_not_blindly_rollback(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    env.state.lose_report = True
    with pytest.raises(UnknownResourceOutcome, match="could not be observed"):
        env.execute()
    assert env.state.restarts == 1 and env.files[admission.PREVIOUS_BINARY] == OLD


def test_rollback_without_fresh_report_is_not_success(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    env.state.fail_check = True
    env.state.fail_restore_report = True
    with pytest.raises(UnknownResourceOutcome, match="telemetry not confirmed"):
        env.execute()
    assert env.state.restarts == 2 and env.files[admission.MONITOR_BINARY] == OLD


def test_topology_change_after_staging_leaves_running_monitor_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    admission.reviewed_relay_topology.return_value = (PREVIEW.node_id, 4, PREVIEW.realm_units)
    with pytest.raises(ResourceReconcileError, match="topology changed"):
        env.execute()
    assert env.state.restarts == 0 and env.files[admission.MONITOR_BINARY] == OLD


def test_foreign_unit_after_staging_prevents_restart(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    env.files[admission.MONITOR_UNIT_PATH] = b"foreign unit"
    with pytest.raises(ResourceReconcileError, match="digest changed"):
        env.execute()
    assert env.state.restarts == 0 and env.files[admission.MONITOR_BINARY] == OLD

def test_existing_allowlist_is_reused(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    env.files[admission.REALM_CONFIG] = (UNIT + "\n").encode()
    review = replace(PREVIEW, reuse_units=True)
    monkeypatch.setattr(admission, "preview_relay_monitor_upgrade", Mock(return_value=review))
    env.execute(review)
    env.conn.put_text.assert_not_called()
    assert env.state.restarts == 1


def test_changed_allowlist_blocks_upgrade(monkeypatch: pytest.MonkeyPatch) -> None:
    env = _fixture(monkeypatch)
    env.files[admission.REALM_CONFIG] = b"other.service\n"
    review = replace(PREVIEW, reuse_units=True)
    monkeypatch.setattr(admission, "preview_relay_monitor_upgrade", Mock(return_value=review))
    with pytest.raises(ResourceReconcileError, match="allowlist differs"):
        env.execute(review)
    env.conn.put_bytes.assert_not_called()
    assert env.state.restarts == 0
