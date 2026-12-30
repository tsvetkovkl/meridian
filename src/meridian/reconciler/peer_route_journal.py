"""Durable ownership evidence for future managed IPv4 peer routes.

This module performs local journal I/O only, never routes or systemd mutations.
Callers must keep the peer lock across inspection, mutation and journal updates,
arm independent rollback before adding a route, and never adopt a route on
the strength of its appearance alone.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Literal

from meridian.diagnostics.mtu_probe import peer_ipv4
from meridian.diagnostics.peer_route_review import PeerRouteReview, RouteReviewRefused
from meridian.reconciler.peer_route_guard import GuardedPeerRoute, PeerRouteState

Phase = Literal["prepared", "installed", "committed", "retiring", "failed"]
_HEX = re.compile(r"[0-9a-f]{64}")
_BOOT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_MAX_RECORD = 8192


def _boot(value: str) -> str:
    if not isinstance(value, str) or not _BOOT_ID.fullmatch(value):
        raise ValueError("Invalid boot identity.")
    return value


def _validate_review(review: PeerRouteReview) -> None:
    for address in (review.peer, review.source, review.gateway):
        if peer_ipv4(address) != address:
            raise ValueError("Noncanonical peer route address.")
    if review.peer in (review.source, review.gateway):
        raise ValueError("Peer route must not target its source or gateway.")
    if not isinstance(review.device, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", review.device):
        raise ValueError("Invalid peer route interface.")
    numbers = (review.interface_mtu, review.default_metric, review.mtu, review.advmss, review.metric)
    if any(type(number) is not int for number in numbers):
        raise ValueError("Invalid peer route numeric parameters.")
    if (
        not 1280 <= review.mtu <= min(1500, review.interface_mtu)
        or review.advmss != review.mtu - 40
        or review.metric != 42760
        or not 0 <= review.default_metric <= 2**32 - 1
    ):
        raise ValueError("Invalid peer route parameters.")


@dataclass(frozen=True)
class PeerRouteJournal:
    """Desired route and positive ownership evidence from a particular boot."""

    owner_id: str
    boot_id: str
    phase: Phase
    review: PeerRouteReview
    attempt_id: str
    deadline_ns: int
    restoring: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.owner_id, str) or not _HEX.fullmatch(self.owner_id):
            raise ValueError("Invalid peer route owner identity.")
        _boot(self.boot_id)
        if not isinstance(self.attempt_id, str) or not re.fullmatch(r"[0-9a-f]{32}", self.attempt_id):
            raise ValueError("Invalid peer route attempt identity.")
        if type(self.deadline_ns) is not int or self.deadline_ns <= 0 or type(self.restoring) is not bool:
            raise ValueError("Invalid peer route attempt metadata.")
        if self.phase not in ("prepared", "installed", "committed", "retiring", "failed"):
            raise ValueError("Invalid peer route journal phase.")
        if (self.phase == "failed" and not self.restoring) or (
            self.phase in ("committed", "retiring") and self.restoring
        ):
            raise ValueError("Invalid restoration phase.")
        _validate_review(self.review)

    def require_owner(self, owner_id: str) -> None:
        """The caller compares the record to its own fleet/resource identity."""
        if self.owner_id != owner_id:
            raise RouteReviewRefused("Peer route belongs to another owner.")

    def state(self, exact_json: str, boot_id: str) -> PeerRouteState:
        # A prepared record is only intent, never ownership. A boot boundary
        # invalidates kernel ownership even if an identical route reappears.
        fingerprint = (
            self.review.fingerprint
            if _boot(boot_id) == self.boot_id and self.phase in ("installed", "committed", "retiring")
            else None
        )
        return GuardedPeerRoute(self.review).state(exact_json, owner_fingerprint=fingerprint)

    def record_add_success(self, boot_id: str) -> PeerRouteJournal:
        """Call ONLY after a successful guarded add under the peer lock."""
        if self.phase != "prepared" or _boot(boot_id) != self.boot_id:
            raise RouteReviewRefused("No prepared add in the current boot.")
        return replace(self, phase="installed")

    def commit(self, exact_json: str, boot_id: str) -> PeerRouteJournal:
        if self.phase != "installed" or self.state(exact_json, boot_id) is not PeerRouteState.OWNED:
            raise RouteReviewRefused("Cannot commit an unverified peer route.")
        return replace(self, phase="committed", restoring=False)

    def prepare_restore(
        self, fresh_snapshot: str, boot_id: str, attempt_id: str, deadline_ns: int
    ) -> PeerRouteJournal:
        """Permit restoration only from committed intent and fresh absent-route evidence."""
        if self.phase != "committed" or _boot(boot_id) == self.boot_id or attempt_id == self.attempt_id:
            raise RouteReviewRefused("Only a committed peer route may be restored in a new boot and attempt.")
        GuardedPeerRoute(self.review).add_argv(fresh_snapshot, approved_fingerprint=self.review.fingerprint)
        return replace(
            self, phase="prepared", boot_id=_boot(boot_id), attempt_id=attempt_id, deadline_ns=deadline_ns, restoring=True
        )

    def begin_retirement(self) -> PeerRouteJournal:
        """Disable restoration durably before attempting removal."""
        if self.phase != "committed":
            raise RouteReviewRefused("Only a committed route can begin retirement.")
        return replace(self, phase="retiring")

    def restoration_failed(self, exact_json: str, boot_id: str) -> PeerRouteJournal:
        if (
            not self.restoring or self.phase not in ("prepared", "installed")
            or self.state(exact_json, boot_id) is not PeerRouteState.ABSENT
        ):
            raise RouteReviewRefused("Cannot mark restoration failed without absent-route evidence.")
        return replace(self, phase="failed")

    def removal_argv(self, exact_json: str, boot_id: str) -> tuple[str, ...] | None:
        if self.phase == "committed":
            raise RouteReviewRefused("Retirement must be recorded before removal.")
        state = self.state(exact_json, boot_id)
        if state is PeerRouteState.CONFLICT:
            raise RouteReviewRefused("Peer route is unowned, changed, or from another boot; refusing deletion.")
        return GuardedPeerRoute(self.review).rollback_argv(
            exact_json, owner_fingerprint=self.review.fingerprint if state is PeerRouteState.OWNED else None
        )

    def encode(self) -> bytes:
        document = {"version": 2, **asdict(self), "fingerprint": self.review.fingerprint}
        return (json.dumps(document, sort_keys=True) + "\n").encode()

    @classmethod
    def decode(cls, data: bytes) -> PeerRouteJournal:
        if len(data) > _MAX_RECORD:
            raise ValueError("Peer route journal exceeds its size limit.")
        raw = json.loads(data)
        if (
            not isinstance(raw, dict)
            or set(raw) != {"version", "owner_id", "boot_id", "phase", "review", "fingerprint",
                            "attempt_id", "deadline_ns", "restoring"}
            or type(raw["version"]) is not int
            or raw["version"] != 2
            or not isinstance(raw["review"], dict)
        ):
            raise ValueError("Invalid peer route journal format.")
        try:
            review = PeerRouteReview(**raw["review"])
            journal = cls(
                raw["owner_id"], raw["boot_id"], raw["phase"], review,
                raw["attempt_id"], raw["deadline_ns"], raw["restoring"],
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid peer route journal record.") from exc
        if raw["fingerprint"] != review.fingerprint:
            raise ValueError("Peer route journal fingerprint mismatch.")
        return journal


def _private_dir(path: Path, uid: int) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Peer route directory must be private and owned by the service user.")


def _private_file(fd: int, uid: int) -> None:
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != uid
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
    ):
        raise ValueError("Unsafe peer route journal or lock file.")


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class LockedPeerJournal:
    """Access one durable record while the shared per-peer flock is held."""

    def __init__(self, path: Path, peer: str, uid: int) -> None:
        self.path = path
        self.peer = peer
        self.uid = uid
        self._active = True

    def load(self) -> PeerRouteJournal | None:
        if not self._active:
            raise RuntimeError("Peer route journal lock has been released.")
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as handle:
            _private_file(handle.fileno(), self.uid)
            journal = PeerRouteJournal.decode(handle.read(_MAX_RECORD + 1))
        if journal.review.peer != self.peer:
            raise ValueError("Peer route journal belongs to another peer.")
        return journal

    def save(self, journal: PeerRouteJournal, *, expected: PeerRouteJournal | None) -> None:
        """Compare-and-swap a record, preserving identity and fsyncing before return."""
        if self.load() != expected:
            raise RouteReviewRefused("Peer route journal changed; inspect again.")
        if journal.review.peer != self.peer:
            raise ValueError("Peer route journal belongs to another peer.")
        if expected is None:
            if journal.phase != "prepared" or journal.restoring:
                raise RouteReviewRefused("New route journal must start prepared.")
        else:
            transitions = {
                ("prepared", "installed"),
                ("installed", "committed"),
                ("committed", "prepared"),
                ("committed", "retiring"),
                ("prepared", "failed"),
                ("installed", "failed"),
            }
            if (
                journal.owner_id != expected.owner_id
                or journal.review != expected.review
                or (expected.phase, journal.phase) not in transitions
                or (
                    journal.phase == "prepared"
                    and (journal.boot_id == expected.boot_id or journal.attempt_id == expected.attempt_id
                         or not journal.restoring)
                )
                or (
                    journal.phase != "prepared" and (
                        journal.boot_id != expected.boot_id or journal.attempt_id != expected.attempt_id
                        or journal.deadline_ns != expected.deadline_ns
                    )
                )
                or (journal.phase == "failed" and not expected.restoring)
                or (journal.phase not in ("prepared", "committed") and journal.restoring != expected.restoring)
                or (journal.phase == "committed" and journal.restoring)
            ):
                raise RouteReviewRefused("Invalid peer route journal transition.")
        fd, name = tempfile.mkstemp(prefix=".pending-", dir=self.path.parent)
        pending = Path(name)
        try:
            with os.fdopen(fd, "wb") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(journal.encode())
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(pending, self.path)
            _sync_directory(self.path.parent)
        finally:
            pending.unlink(missing_ok=True)

    def clear(self, *, expected: PeerRouteJournal, exact_json: str, boot_id: str) -> None:
        """Forget only after fresh successful evidence that the exact route is absent."""
        if self.load() != expected:
            raise RouteReviewRefused("Peer route journal changed; inspect again.")
        if expected.phase == "committed" or expected.state(exact_json, boot_id) is not PeerRouteState.ABSENT:
            raise RouteReviewRefused("Cannot forget a committed or present peer route.")
        self.path.unlink()
        _sync_directory(self.path.parent)


@contextmanager
def locked_peer_journal(
    state_dir: Path, lock_dir: Path, peer: str, *, uid: int = 0
) -> Iterator[LockedPeerJournal]:
    """The future systemd worker uses /var/lib and the trial's /run lock directory.

    Directories must already exist, be owned by uid and have mode 0700. The lock
    basename is identical to the existing temporary trial worker's peer lock.
    """
    import fcntl

    peer = peer_ipv4(peer)
    _private_dir(state_dir, uid)
    _private_dir(lock_dir, uid)
    fd = os.open(lock_dir / peer, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb") as handle:
        _private_file(handle.fileno(), uid)
        fcntl.flock(handle, fcntl.LOCK_EX)
        journal = LockedPeerJournal(state_dir / (peer + ".json"), peer, uid)
        try:
            yield journal
        finally:
            journal._active = False
