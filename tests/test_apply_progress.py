"""Interactive rendering of reviewed-apply progress events."""

from __future__ import annotations

import io

import pytest
from rich.console import Console

from meridian.commands import apply_progress
from meridian.commands.apply_progress import RichApplyReporter
from meridian.core.models import Event, ResourceRef
from meridian.core.output import OperationContext


@pytest.fixture
def stderr(monkeypatch: pytest.MonkeyPatch) -> io.StringIO:
    buffer = io.StringIO()
    monkeypatch.setattr(apply_progress, "err_console", Console(file=buffer, width=120, highlight=False))
    return buffer


def _event(event_type: str, kind: str, server: str, *, index: int, total: int, **data: object) -> Event:
    return OperationContext().events.event(
        event_type,  # type: ignore[arg-type]
        resource=ResourceRef(kind=kind, id=f"{kind}:x", name=server),
        message=str(data.pop("message", "")),
        data={"index": index, "total": total, **data},
    )


def test_converged_actions_stay_silent_and_changes_name_the_server(stderr: io.StringIO) -> None:
    reporter = RichApplyReporter(server_label={"srv-1": "server-1"}.get)

    reporter.emit(_event("plan.action.started", "firewall_rule", "srv-1", index=1, total=2))
    reporter.emit(_event("plan.action.completed", "firewall_rule", "srv-1", index=1, total=2, status="converged"))
    reporter.emit(_event("plan.action.started", "server_baseline", "srv-1", index=2, total=2))
    reporter.emit(
        _event("plan.action.completed", "server_baseline", "srv-1", index=2, total=2, status="applied", changed=True)
    )

    lines = stderr.getvalue().splitlines()
    assert lines == ["  ✓ Prepare server on server-1"]


def test_failure_line_carries_the_driver_error_and_stops_the_spinner(stderr: io.StringIO) -> None:
    reporter = RichApplyReporter()

    reporter.emit(_event("plan.action.started", "certificate", "", index=1, total=1))
    reporter.emit(
        _event("plan.action.failed", "certificate", "", index=1, total=1, status="failed", message="acme.sh timed out")
    )

    assert "✗ TLS certificate: acme.sh timed out" in stderr.getvalue()
    assert reporter._status is None


def test_progress_speaks_the_wizard_language_while_events_stay_english(stderr: io.StringIO) -> None:
    from meridian import i18n

    i18n.set_locale("ru")
    try:
        reporter = RichApplyReporter(server_label={"srv-1": "otter"}.get)
        reporter.emit(_event("plan.action.started", "server_baseline", "srv-1", index=1, total=1))
        reporter.emit(OperationContext().events.event("provision.step.started", message="Install Docker"))
        assert reporter._action == "[1/1] Подготовка сервера: otter"
        done = {"status": "applied", "changed": True}
        reporter.emit(_event("plan.action.completed", "server_baseline", "srv-1", index=1, total=1, **done))
    finally:
        i18n.set_locale("en")

    assert stderr.getvalue().splitlines() == ["  ✓ Подготовка сервера: otter"]


def test_stalled_connection_is_a_translated_retry_line_not_a_failure(stderr: io.StringIO) -> None:
    from meridian import i18n

    reporter = RichApplyReporter(server_label={"srv-1": "server-1"}.get)
    reporter.emit(_event("plan.action.started", "certificate", "srv-1", index=1, total=1))
    stalled = {"code": "connection_stalled", "attempt": 1, "message": "connection stalled, retrying"}
    reporter.emit(_event("warning", "certificate", "srv-1", index=1, total=1, **stalled))
    i18n.set_locale("ru")
    try:
        reporter.emit(OperationContext().events.event("warning", data={"code": "connection_stalled"}))
    finally:
        i18n.set_locale("en")

    assert stderr.getvalue().splitlines() == [
        "  ↻ TLS certificate on server-1 — connection stalled, retrying…",
        "  ↻ соединение зависло, повторяем…",
    ]
    assert reporter._status is not None  # the action is still running
    reporter.close()


@pytest.mark.parametrize(
    ("locale", "label"),
    [
        ("en", "Peer MTU/MSS route"),
        ("ru", "Маршрут MTU/MSS"),
        ("zh", "对端 MTU/MSS 路由"),
        ("fa", "مسیر MTU/MSS"),
    ],
)
def test_peer_mtu_progress_survives_reviewed_apply(
    stderr: io.StringIO, locale: str, label: str
) -> None:
    from typing import cast

    from meridian import i18n

    previous = i18n.current_locale()
    i18n.set_locale(cast(i18n.Locale, locale))
    try:
        with RichApplyReporter() as reporter:
            reporter.emit(_event("plan.action.started", "peer_mtu", "", index=1, total=1))
            assert reporter._action == f"[1/1] {label}"
            reporter.emit(_event("plan.action.completed", "peer_mtu", "", index=1, total=1, status="converged"))
        assert stderr.getvalue() == ""

        with RichApplyReporter() as reporter:
            reporter.emit(_event("plan.action.started", "peer_mtu", "", index=1, total=1))
            reporter.emit(
                _event("plan.action.completed", "peer_mtu", "", index=1, total=1, status="applied", changed=True)
            )
        assert label in stderr.getvalue()
    finally:
        i18n.set_locale(previous)


def test_missing_resource_label_does_not_abort_apply(stderr: io.StringIO) -> None:
    with RichApplyReporter() as reporter:
        reporter.emit(_event("plan.action.started", "future_kind", "", index=1, total=1))
        assert reporter._action == "[1/1] future_kind"
        reporter.emit(
            _event("plan.action.completed", "future_kind", "", index=1, total=1, status="applied", changed=True)
        )

    assert "future_kind" in stderr.getvalue()
