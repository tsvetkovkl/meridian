"""Publish the inactive first-install worker through Meridian's text SSH boundary.

This adapter is only used by the isolated candidate, not fleet apply. The remote
installer is unchanged and owns non-replacement and systemd inventory checks.
"""

from __future__ import annotations

import base64
import hashlib
import shlex
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from meridian.reconciler import peer_route_installer
from meridian.reconciler.peer_route_worker_bundle import worker_bundle
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT
from meridian.reconciler.resources import ResourceReconcileError

if TYPE_CHECKING:
    from meridian.ssh import ServerConnection

# ServerConnection.run accepts text stdin, so transport the exact ZIP as bounded
# ASCII and pass decoded bytes to the existing installer without a temporary file.
DECODE_AND_INSTALL = """import base64
import subprocess
import sys

limit = int(sys.argv[1])
encoded_limit = 4 * ((limit + 2) // 3)
encoded = sys.stdin.buffer.read(encoded_limit + 1)
if not encoded or len(encoded) > encoded_limit:
    raise SystemExit("Invalid worker transport size.")
try:
    bundle = base64.b64decode(encoded, validate=True)
except ValueError:
    raise SystemExit("Invalid worker transport encoding.")
if not 0 < len(bundle) <= limit:
    raise SystemExit("Invalid worker bundle size.")
result = subprocess.run(
    [sys.executable, "-I", "-c", *sys.argv[2:]], input=bundle, check=False,
)
raise SystemExit(result.returncode)
"""


class PeerMtuWorkerInstaller:
    """Preview and explicitly publish only the unchanged reviewed artifact pair."""

    def __init__(self, connection: ServerConnection) -> None:
        self.connection = connection

    def install(self) -> None:
        bundle = worker_bundle()
        if peer_route_installer.__file__ is None:
            raise ResourceReconcileError("Peer MTU installer source unavailable.")
        program = Path(peer_route_installer.__file__).read_text(encoding="utf-8")
        if not 0 < len(bundle) <= peer_route_installer.MAX_BUNDLE:
            raise ResourceReconcileError("Peer MTU worker bundle exceeds the reviewed size limit.")
        bundle_hash = hashlib.sha256(bundle).hexdigest()
        unit_hash = hashlib.sha256(RESTORE_UNIT.encode()).hexdigest()
        encoded = base64.b64encode(bundle).decode("ascii")
        self._execute("preview", program, encoded, bundle_hash, unit_hash)
        self._execute("install", program, encoded, bundle_hash, unit_hash)

    def _execute(
        self,
        mode: Literal["preview", "install"],
        program: str,
        encoded: str,
        bundle_hash: str,
        unit_hash: str,
    ) -> None:
        command = shlex.join((
            "/usr/bin/python3", "-I", "-c", DECODE_AND_INSTALL,
            str(peer_route_installer.MAX_BUNDLE), program, mode,
            bundle_hash, unit_hash, RESTORE_UNIT,
        ))
        try:
            result = self.connection.run(command, input=encoded, timeout=180, retries=1)
        except Exception as exc:
            raise ResourceReconcileError(
                f"Peer MTU worker {mode} result unavailable; inspect artifacts before retrying.",
                hint="No route action was requested.",
            ) from exc

        prefix = "Will install" if mode == "preview" else "Installed"
        output_lines = result.stdout.strip().splitlines()
        lines = set(output_lines)
        expected_bundle = {
            f"Worker bundle: {prefix}; sha256={bundle_hash}",
            f"Worker bundle: unchanged; sha256={bundle_hash}",
        }
        expected_unit = {
            f"Restore template: {prefix}; sha256={unit_hash}",
            f"Restore template: unchanged; sha256={unit_hash}",
        }
        if (
            result.returncode != 0
            or len(lines.intersection(expected_bundle)) != 1
            or len(lines.intersection(expected_unit)) != 1
            or "Restore instances: none; no unit enabled or started. No route changes." not in lines
            or len(output_lines) != 3
        ):
            raise ResourceReconcileError(
                f"Peer MTU worker {mode} refused or unverified; inspect artifacts before retrying.",
                hint="No route action was requested; incomplete installations require inspection.",
            )
