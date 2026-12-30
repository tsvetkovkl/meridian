"""Detached peer route worker, not yet connected to fleet apply.

All mutations must run in systemd services under the shared per-peer lock.
A staged add expires unless an explicit commit verifies the route. Restore is
only attempted on a new boot from committed intent; failed restoration leaves
a durable failure record. The worker never replaces a route.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path

from meridian.diagnostics.mtu_probe import peer_ipv4
from meridian.diagnostics.peer_route_review import RouteReviewRefused
from meridian.reconciler.peer_route_guard import GuardedPeerRoute, PeerRouteState, guarded_peer_route
from meridian.reconciler.peer_route_journal import LockedPeerJournal, PeerRouteJournal, locked_peer_journal
from meridian.reconciler.peer_route_trial import checked, exact_routes, snapshot

STATE_DIR = Path("/var/lib/netmtu")
LOCK_DIR = Path("/run/netmtu-locks")
WORKER = Path("/usr/lib/netmtu/worker.zip")
BOOT_ID_FILE = Path("/proc/sys/kernel/random/boot_id")
ROLLBACK_SECONDS = 180

# Rendered only; no installation is performed by this module.
RESTORE_UNIT = """[Unit]
Description=Restore reviewed IPv4 peer route
Wants=network-online.target
After=network-online.target
ConditionPathExists=/var/lib/netmtu/%i.json

[Service]
Type=oneshot
UMask=0077
TimeoutStartSec=90s
ExecStart=/usr/bin/python3 -I /usr/lib/netmtu/worker.zip restore %i

[Install]
WantedBy=multi-user.target
"""


def boot_id() -> str:
    return BOOT_ID_FILE.read_text(encoding="ascii").strip()


def monotonic_ns() -> int:
    return time.monotonic_ns()


def new_attempt() -> str:
    return uuid.uuid4().hex


def _timer_name(record: PeerRouteJournal) -> str:
    return "netmtu-" + record.attempt_id + "-rollback"


def _timer_active(record: PeerRouteJournal) -> None:
    if checked(("systemctl", "is-active", _timer_name(record) + ".timer")).strip() != "active":
        raise RuntimeError("Independent route rollback timer is not active.")


def arm_rollback(record: PeerRouteJournal) -> None:
    checked((
        "systemd-run", "--unit=" + _timer_name(record),
        f"--on-active={ROLLBACK_SECONDS}s", "--timer-property=AccuracySec=1s",
        "--property=Type=oneshot", "--property=TimeoutStartSec=90s",
        "/usr/bin/python3", "-I", str(WORKER), "rollback", record.review.peer,
        record.owner_id, record.attempt_id,
    ))
    _timer_active(record)


def _require_before_deadline(record: PeerRouteJournal, current_boot: str) -> None:
    if current_boot != record.boot_id or monotonic_ns() >= record.deadline_ns:
        raise RouteReviewRefused("Peer route staging deadline has expired.")


def _stage_add(journal: LockedPeerJournal, record: PeerRouteJournal) -> PeerRouteJournal:
    """Record is already durable. Arm rollback and repeat review before add."""
    arm_rollback(record)
    guard = GuardedPeerRoute(record.review)
    argv = guard.add_argv(snapshot(record.review.peer), approved_fingerprint=record.review.fingerprint)
    _timer_active(record)
    _require_before_deadline(record, boot_id())
    checked(argv)
    # A positive command receipt, not a matching route, grants ownership.
    installed = record.record_add_success(boot_id())
    journal.save(installed, expected=record)
    if installed.state(exact_routes(record.review.peer), boot_id()) is not PeerRouteState.OWNED:
        raise RouteReviewRefused("Added peer route could not be verified; rollback remains armed.")
    return installed


def stage(journal: LockedPeerJournal, source: str, mtu: int, approval: str, owner: str) -> PeerRouteJournal:
    if journal.load() is not None:
        raise RouteReviewRefused("A peer route journal already exists; inspect or retire it first.")
    guard = guarded_peer_route(snapshot(journal.peer), journal.peer, mtu)
    if guard.review.source != peer_ipv4(source) or guard.review.fingerprint != approval:
        raise RouteReviewRefused("Peer route source or review changed; review again.")
    prepared = PeerRouteJournal(
        owner, boot_id(), "prepared", guard.review, new_attempt(),
        monotonic_ns() + ROLLBACK_SECONDS * 1_000_000_000,
    )
    journal.save(prepared, expected=None)
    return _stage_add(journal, prepared)


def _commit(journal: LockedPeerJournal, record: PeerRouteJournal) -> PeerRouteJournal:
    current_boot = boot_id()
    _require_before_deadline(record, current_boot)
    _timer_active(record)
    committed = record.commit(exact_routes(journal.peer), current_boot)
    _require_before_deadline(record, boot_id())
    journal.save(committed, expected=record)
    # Do not cancel the timer: its matching callback observes committed and does nothing.
    return committed


def commit(journal: LockedPeerJournal, owner: str, attempt: str) -> PeerRouteJournal:
    record = journal.load()
    if record is None:
        raise RouteReviewRefused("No peer route attempt to commit.")
    record.require_owner(owner)
    if record.attempt_id != attempt:
        raise RouteReviewRefused("Peer route attempt changed.")
    if record.phase == "committed":
        if record.state(exact_routes(journal.peer), boot_id()) is not PeerRouteState.OWNED:
            raise RouteReviewRefused("Committed peer route is no longer verified.")
        return record
    if record.phase != "installed" or record.restoring:
        raise RouteReviewRefused("No installed manual stage to commit.")
    return _commit(journal, record)


def _remove(
    journal: LockedPeerJournal, record: PeerRouteJournal, *, preserve_failed_restore: bool
) -> None:
    current_boot = boot_id()
    argv = record.removal_argv(exact_routes(journal.peer), current_boot)
    if argv is not None:
        checked(argv)
    evidence = exact_routes(journal.peer)
    if record.state(evidence, current_boot) is not PeerRouteState.ABSENT:
        raise RouteReviewRefused("Peer route remains present; refusing to forget it.")
    if preserve_failed_restore and record.restoring and record.phase in ("prepared", "installed"):
        journal.save(record.restoration_failed(evidence, current_boot), expected=record)
    else:
        journal.clear(expected=record, exact_json=evidence, boot_id=current_boot)


def rollback(journal: LockedPeerJournal, owner: str, attempt: str) -> str:
    record = journal.load()
    if (
        record is None
        or record.owner_id != owner
        or record.attempt_id != attempt
        or record.boot_id != boot_id()
        or record.phase not in ("prepared", "installed")
    ):
        # A stale timer must never mutate a later attempt or a committed route.
        return "No pending route for this rollback."
    _remove(journal, record, preserve_failed_restore=True)
    return "Staged route absent."


def retire(journal: LockedPeerJournal, owner: str) -> str:
    record = journal.load()
    if record is None:
        # Absence of a journal does not imply absence of an unowned route.
        if json.loads(exact_routes(journal.peer)) != []:
            raise RouteReviewRefused("No ownership journal; refusing to touch existing route.")
        return "Peer route already absent."
    record.require_owner(owner)
    if record.phase == "committed":
        retiring = record.begin_retirement()
        journal.save(retiring, expected=record)
        record = retiring
    _remove(journal, record, preserve_failed_restore=False)
    return "Peer route absent."


def probe(peer: str, mtu: int) -> None:
    """Conservative prerequisite for automatic restore; never asserts TCP performance."""
    checked(("ping", "-4", "-n", "-M", "do", "-s", str(mtu - 28), "-c", "3", "-w", "8", peer_ipv4(peer)))


def restore(journal: LockedPeerJournal) -> PeerRouteJournal | None:
    record = journal.load()
    if record is None:
        return None
    if record.phase == "retiring":
        raise RouteReviewRefused("Peer route retirement is pending; not restoring.")
    if record.phase != "committed":
        raise RouteReviewRefused("Peer route is not committed; inspect the pending or failed attempt.")
    current_boot = boot_id()
    if record.boot_id == current_boot:
        if record.state(exact_routes(journal.peer), current_boot) is PeerRouteState.OWNED:
            return record
        raise RouteReviewRefused("Committed route drifted in the current boot; inspect before repairing.")
    prepared = record.prepare_restore(
        snapshot(journal.peer), current_boot, new_attempt(),
        monotonic_ns() + ROLLBACK_SECONDS * 1_000_000_000,
    )
    # Test the peer before the change; a failure leaves committed intent untouched.
    probe(journal.peer, record.review.mtu)
    journal.save(prepared, expected=record)
    installed = _stage_add(journal, prepared)
    # A failed test leaves the independently armed rollback to remove the route.
    probe(journal.peer, installed.review.mtu)
    return _commit(journal, installed)


def _check_worker_installation() -> None:
    # A rollback cannot depend on a user-owned or temporary executable.
    directory = WORKER.parent.lstat()
    executable = WORKER.lstat()
    if (
        Path(sys.argv[0]) != WORKER
        or not stat.S_ISDIR(directory.st_mode)
        or not stat.S_ISREG(executable.st_mode)
        or directory.st_uid != 0
        or executable.st_uid != 0
        or directory.st_mode & 0o022
        or executable.st_mode & 0o022
    ):
        raise ValueError("Worker must run from the protected installed bundle.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("stage", "commit", "rollback", "retire", "restore"):
        command = sub.add_parser(action)
        command.add_argument("peer", type=peer_ipv4)
        if action == "stage":
            command.add_argument("source", type=peer_ipv4)
            command.add_argument("mtu", type=int)
            command.add_argument("approval")
        if action != "restore":
            command.add_argument("owner")
        if action in ("commit", "rollback"):
            command.add_argument("attempt")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Root service required.")
    # Invoking the mutation worker outside a detached systemd service is not supported.
    if not re.fullmatch(r"[0-9a-f]{32}", os.environ.get("INVOCATION_ID", "")):
        parser.error("Run the peer route worker as a detached systemd service.")
    if args.action != "restore" and not re.fullmatch(r"[0-9a-f]{64}", args.owner):
        parser.error("Invalid owner identity.")
    if args.action in ("commit", "rollback") and not re.fullmatch(r"[0-9a-f]{32}", args.attempt):
        parser.error("Invalid attempt identity.")
    os.umask(0o077)
    try:
        _check_worker_installation()
        STATE_DIR.mkdir(mode=0o700, exist_ok=True)
        LOCK_DIR.mkdir(mode=0o700, exist_ok=True)
        with locked_peer_journal(STATE_DIR, LOCK_DIR, args.peer) as journal:
            if args.action == "stage":
                result = stage(journal, args.source, args.mtu, args.approval, args.owner)
            elif args.action == "commit":
                result = commit(journal, args.owner, args.attempt)
            elif args.action == "rollback":
                result = rollback(journal, args.owner, args.attempt)
            elif args.action == "retire":
                result = retire(journal, args.owner)
            else:
                result = restore(journal)
        if isinstance(result, PeerRouteJournal):
            print(f"Peer route {result.phase}: {result.review.peer}/32; attempt {result.attempt_id}")
        else:
            print(result or "No peer route intent.")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Peer route {args.action} failed: {exc}")
        return 1
