"""Development-only, time-bounded peer-route trial worker.

Runs as root in a detached systemd service, never inside an SSH process.
The rollback timer is armed before route addition and never cancelled.
No persistent routing files, interface settings or sysctls are changed.
The operator must not edit the same route outside Meridian during a trial.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shlex
import stat
import subprocess
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from meridian.diagnostics.mtu_probe import peer_ipv4
from meridian.diagnostics.peer_route_review import PeerRouteReview, RouteReviewRefused, route_snapshot_command
from meridian.reconciler.peer_route_guard import GuardedPeerRoute, PeerRouteState, guarded_peer_route

MIN_SECONDS = 60
MAX_SECONDS = 600


def checked(argv: Sequence[str]) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False)
    if result.returncode:
        raise RuntimeError(f"{argv[0]} failed (exit {result.returncode}): {result.stderr.strip()}")
    return result.stdout


def snapshot(peer: str) -> str:
    return checked(shlex.split(route_snapshot_command(peer)))


def exact_routes(peer: str) -> str:
    return checked(("ip", "-j", "-4", "route", "show", "table", "all", "exact", f"{peer_ipv4(peer)}/32"))


def atomic_text(path: Path, value: str) -> None:
    pending = path.with_name(path.name + ".tmp")
    with pending.open("x", encoding="utf-8") as handle:
        handle.write(value)
    pending.replace(path)


def arm_rollback(directory: Path, seconds: int) -> str:
    if type(seconds) is not int or not MIN_SECONDS <= seconds <= MAX_SECONDS:
        raise ValueError("Trial duration must be 60–600 seconds.")
    unit = directory.name + "-rollback"
    checked((
        "systemd-run", f"--unit={unit}", f"--on-active={seconds}s",
        "--timer-property=AccuracySec=1s", "--property=Type=oneshot",
        "--property=TimeoutStartSec=90s",
        "/usr/bin/python3", str(directory / "trial.zip"), "rollback", str(directory),
    ))
    if checked(("systemctl", "is-active", unit + ".timer")).strip() != "active":
        raise RuntimeError("Rollback timer is not active; refusing mutation.")
    return unit + ".timer"


def apply_trial(directory: Path, peer: str, mtu: int, approval: str, seconds: int) -> str:
    """Called with the peer lock held by the detached service."""
    peer = peer_ipv4(peer)
    guard = guarded_peer_route(snapshot(peer), peer, mtu)
    if approval != guard.review.fingerprint:
        raise RouteReviewRefused("Review changed; run a fresh preview.")
    atomic_text(directory / "review.json", json.dumps(asdict(guard.review)))
    # Prepare ownership data before the mutation; publish it only after ip
    # confirms creation. The timer cannot observe the gap while our lock is held.
    atomic_text(directory / "owner.pending", approval + "\n")
    timer = arm_rollback(directory, seconds)
    argv = guard.add_argv(snapshot(peer), approved_fingerprint=approval)
    checked(argv)
    (directory / "owner.pending").replace(directory / "owner")
    if guard.state(exact_routes(peer), owner_fingerprint=approval) is not PeerRouteState.OWNED:
        raise RouteReviewRefused("Added route could not be verified; rollback remains armed.")
    return f"Trial active: {peer}/32 mtu {mtu} advmss {guard.review.advmss}; rollback: {timer} ({seconds}s)."


def read_review(directory: Path) -> PeerRouteReview:
    return PeerRouteReview(**json.loads((directory / "review.json").read_text(encoding="utf-8")))


def rollback_trial(directory: Path) -> str:
    """Called with the same peer lock; never delete an unowned/changed route."""
    guard = GuardedPeerRoute(read_review(directory))
    owner = directory / "owner"
    fingerprint = owner.read_text(encoding="utf-8").strip() if owner.is_file() else None
    argv = guard.rollback_argv(exact_routes(guard.review.peer), owner_fingerprint=fingerprint)
    if argv is not None:
        checked(argv)
        if guard.state(exact_routes(guard.review.peer), owner_fingerprint=fingerprint) is not PeerRouteState.ABSENT:
            raise RouteReviewRefused("Exact route still present after rollback; manual inspection required.")
    owner.unlink(missing_ok=True)
    return f"Rollback complete: {guard.review.peer}/32 absent."


def private_directory(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Trial directory must be root-owned and mode 0700.")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("apply", "rollback"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("peer", nargs="?")
    parser.add_argument("mtu", type=int, nargs="?")
    parser.add_argument("approval", nargs="?")
    parser.add_argument("seconds", type=int, nargs="?")
    args = parser.parse_args()
    directory = args.directory
    if os.geteuid() != 0 or directory.parent != Path("/run") or not re.fullmatch(r"netmtu-[a-z0-9_]+", directory.name):
        raise ValueError("A root-owned trial runtime directory is required.")
    private_directory(directory)
    os.umask(0o077)
    try:
        if args.action == "apply":
            if args.peer is None or args.mtu is None or args.approval is None or args.seconds is None:
                raise ValueError("Incomplete trial parameters.")
            if not MIN_SECONDS <= args.seconds <= MAX_SECONDS or not re.fullmatch(r"[0-9a-f]{64}", args.approval):
                raise ValueError("Invalid trial duration or review fingerprint.")
            peer = peer_ipv4(args.peer)
        else:
            peer = read_review(directory).peer
        lock_dir = Path("/run/netmtu-locks")
        lock_dir.mkdir(mode=0o700, exist_ok=True)
        private_directory(lock_dir)
        fd = os.open(lock_dir / peer_ipv4(peer), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if args.action == "apply":
                message = apply_trial(directory, peer, args.mtu, args.approval, args.seconds)
            else:
                message = rollback_trial(directory)
        atomic_text(directory / (args.action + ".result"), message + "\n")
        print(message)
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        message = f"{args.action.upper()} FAILED: {exc}"
        atomic_text(directory / (args.action + ".result"), message + "\n")
        print(message)
        return 1

