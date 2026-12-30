"""DEV-only orchestration of the installed peer route worker.

No fleet apply integration. Never remove or replace a route directly.
An ambiguous mutation result requires observation, not automatic retries.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from subprocess import CompletedProcess

from meridian.diagnostics.mtu_probe import peer_ipv4
from meridian.diagnostics.peer_route_status import REMOTE_STATUS, classify_status
from meridian.reconciler.peer_route_guard import PeerRouteState
from meridian.reconciler.peer_route_journal import PeerRouteJournal
from meridian.reconciler.peer_route_worker_bundle import worker_bundle
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT

Runner = Callable[[tuple[str, ...], int], CompletedProcess[str]]
Confirm = Callable[[str, float], bool]


@dataclass(frozen=True)
class Observation:
    state: str
    record: PeerRouteJournal | None
    owned: bool


class PeerRouteControl:
    def __init__(self, run: Runner, source: str, peer: str, owner: str) -> None:
        self.run = run
        self.source, self.peer = peer_ipv4(source), peer_ipv4(peer)
        if self.source == self.peer or not re.fullmatch(r"[0-9a-f]{64}", owner):
            raise ValueError("Invalid directional route identity.")
        self.owner = owner
        self.bundle_hash = hashlib.sha256(worker_bundle()).hexdigest()
        self.unit_hash = hashlib.sha256(RESTORE_UNIT.encode()).hexdigest()
        self.unit = f"netmtu-restore@{self.peer}.service"

    def checked(self, argv: tuple[str, ...], timeout: int = 20) -> str:
        result = self.run(argv, timeout)
        if result.returncode:
            raise RuntimeError(
                f"{argv[0]} failed ({result.returncode}); inspect remote state before retrying."
            )
        return result.stdout.strip()

    def observe(self) -> Observation:
        output = self.checked(("/usr/bin/python3", "-I", "-c", REMOTE_STATUS, self.peer))
        status = classify_status(
            output, source=self.source, peer=self.peer, owner=self.owner,
            bundle_hash=self.bundle_hash, unit_hash=self.unit_hash,
        )
        raw = json.loads(output)
        if raw["bundle"] != self.bundle_hash or raw["unit"] != self.unit_hash:
            raise ValueError("Installed worker or restore template does not match local artifacts.")
        if status.state == "conflict":
            raise ValueError(status.detail)
        record = PeerRouteJournal.decode(raw["record"].encode()) if raw["record"] is not None else None
        owned = record is not None and record.state(
            json.dumps(raw["routes"]), raw["boot"]
        ) is PeerRouteState.OWNED
        return Observation(status.state, record, owned)

    def unit_state(self) -> str:
        # Reject aliases, masks, custom fragments, drop-ins and active/jobs.
        properties = self.checked((
            "systemctl", "show", self.unit, "--all", "--property=LoadState,FragmentPath,DropInPaths,"
            "UnitFileState,ActiveState,Job,NeedDaemonReload"
        ))
        values = dict(line.split("=", 1) for line in properties.splitlines())
        if (
            values.get("LoadState") != "loaded"
            or values.get("FragmentPath") != "/etc/systemd/system/netmtu-restore@.service"
            or values.get("DropInPaths") != ""
            or values.get("ActiveState") != "inactive"
            or values.get("Job") not in ("", "0")
            or values.get("NeedDaemonReload") != "no"
            or values.get("UnitFileState") not in ("disabled", "enabled")
        ):
            raise ValueError("Restore unit is not the expected inactive, unmodified unit.")
        return values["UnitFileState"]

    def worker(self, action: str, *args: str) -> None:
        # The worker remains independent of SSH and keeps its own rollback.
        unit = f"netmtu-dev-{action}-{uuid.uuid4().hex}"
        print(f"Worker: {unit}.service", flush=True)
        self.checked((
            "systemd-run", "--wait", f"--unit={unit}", "--property=Type=oneshot",
            "--property=TimeoutStartSec=90s", "/usr/bin/python3", "-I",
            "/usr/lib/netmtu/worker.zip", action, self.peer, *args,
        ), 110)

    def probe(self, mtu: int) -> None:
        self.checked(("ping", "-4", "-n", "-M", "do", "-s", str(mtu - 28),
                      "-c", "3", "-w", "8", self.peer), 20)

    def activate(self, expected: PeerRouteJournal) -> None:
        observed = self.observe()
        if observed.state != "committed" or not observed.owned or observed.record != expected:
            raise ValueError("Expected committed route is no longer verified.")
        if self.unit_state() == "disabled":
            # Enable for the NEXT boot only. Never start the restore service here.
            self.checked(("systemctl", "enable", self.unit))
        if self.unit_state() != "enabled" or self.observe() != observed:
            raise RuntimeError("Route committed, but restore activation is not verified.")
        print("Verified: committed route and boot restore enabled.", flush=True)

    def apply(self, mtu: int, review: str, confirm: Confirm) -> bool:
        if not 1280 <= mtu <= 1500 or not re.fullmatch(r"[0-9a-f]{64}", review):
            raise ValueError("Invalid MTU or review fingerprint.")
        if self.observe().state != "unmanaged" or self.unit_state() != "disabled":
            raise ValueError("An unmanaged absent route and disabled restore unit are required.")
        self.probe(mtu)
        started = time.monotonic()
        self.worker("stage", self.source, str(mtu), review, self.owner)
        staged = self.observe()
        record = staged.record
        if (
            staged.state != "pending" or not staged.owned or record is None
            or record.phase != "installed" or record.restoring
            or record.review.mtu != mtu or record.review.fingerprint != review
        ):
            raise ValueError("Staged route not verified; inspect independent rollback.")
        timer = f"netmtu-{record.attempt_id}-rollback.timer"
        if self.checked(("systemctl", "is-active", timer)) != "active":
            raise ValueError("Rollback timer not verified.")
        self.probe(mtu)
        # Conservative client budget; the remote worker also enforces its own deadline.
        remaining = min(90.0, 150.0 - (time.monotonic() - started))
        if remaining <= 0 or not confirm("COMMIT", remaining):
            print("Not confirmed. Independent rollback remains armed; check status after expiry.")
            return False
        if time.monotonic() - started >= 150 or self.observe() != staged:
            raise ValueError("Stage changed or confirmation arrived too late; no commit requested.")
        self.worker("commit", self.owner, record.attempt_id)
        committed = self.observe()
        if (
            committed.state != "committed" or not committed.owned or committed.record is None
            or committed.record != replace(record, phase="committed", restoring=False)
        ):
            raise ValueError("Commit not verified; inspect before enabling restore.")
        print("Route committed. Verifying boot restore activation.", flush=True)
        self.activate(committed.record)
        return True

    def resume_activation(self, review: str) -> None:
        observed = self.observe()
        if (
            observed.state != "committed" or not observed.owned or observed.record is None
            or observed.record.review.fingerprint != review
        ):
            raise ValueError("No matching committed route to activate.")
        self.activate(observed.record)

    def retire(self, confirm: Confirm) -> bool:
        observed = self.observe()
        unit_state = self.unit_state()
        if observed.state not in ("committed", "restore-pending", "drift", "failed", "retiring", "unmanaged"):
            raise ValueError("Pending trial or unknown route; inspect or wait for expiry.")
        if observed.state == "unmanaged":
            if unit_state != "disabled":
                raise ValueError("Enabled restore without a journal; inspect manually.")
            print("Already absent; restore disabled.")
            return True
        if not confirm("RETIRE", 90):
            return False
        if self.observe() != observed or self.unit_state() != unit_state:
            raise ValueError("Route or restore unit changed; review retirement again.")
        if unit_state == "enabled":
            self.checked(("systemctl", "disable", self.unit))
        if self.unit_state() != "disabled" or self.observe() != observed:
            raise ValueError("Restore disablement or route identity not verified; no deletion requested.")
        self.worker("retire", self.owner)
        if self.observe().state != "unmanaged" or self.unit_state() != "disabled":
            raise ValueError("Retirement not verified; inspect before retrying.")
        print("Verified: route and journal absent; boot restore disabled.")
        return True
