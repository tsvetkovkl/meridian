"""Text SSH transport of the unchanged inactive worker; no VPS calls."""

from __future__ import annotations

import base64
import hashlib
import shlex
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from meridian.reconciler import peer_route_installer
from meridian.reconciler.peer_mtu_install_adapter import DECODE_AND_INSTALL, PeerMtuWorkerInstaller
from meridian.reconciler.peer_route_worker_bundle import worker_bundle
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT
from meridian.reconciler.resources import ResourceReconcileError


def receipt(mode: str, *, bundle_hash: str | None = None) -> str:
    prefix = "Will install" if mode == "preview" else "Installed"
    digest = bundle_hash or hashlib.sha256(worker_bundle()).hexdigest()
    unit_hash = hashlib.sha256(RESTORE_UNIT.encode()).hexdigest()
    return (
        f"Worker bundle: {prefix}; sha256={digest}\n"
        f"Restore template: {prefix}; sha256={unit_hash}\n"
        "Restore instances: none; no unit enabled or started. No route changes.\n"
    )


class TestPeerMtuInstallAdapter(unittest.TestCase):
    def test_preview_then_install_same_exact_bytes(self):
        conn = MagicMock()
        conn.run.side_effect = [subprocess.CompletedProcess([], 0, receipt(mode), "")
                                for mode in ("preview", "install")]
        PeerMtuWorkerInstaller(conn).install()
        assert conn.run.call_count == 2
        for call, mode in zip(conn.run.call_args_list, ("preview", "install"), strict=True):
            argv = shlex.split(call.args[0])
            assert argv[:4] == ["/usr/bin/python3", "-I", "-c", DECODE_AND_INSTALL]
            assert int(argv[4]) == peer_route_installer.MAX_BUNDLE
            assert argv[5] == Path(peer_route_installer.__file__).read_text(encoding="utf-8")
            assert argv[6] == mode
            assert argv[7] == hashlib.sha256(worker_bundle()).hexdigest()
            assert argv[8] == hashlib.sha256(RESTORE_UNIT.encode()).hexdigest()
            assert argv[9] == RESTORE_UNIT
            assert base64.b64decode(call.kwargs["input"], validate=True) == worker_bundle()
            assert call.kwargs["retries"] == 1 and call.kwargs["timeout"] == 180

    def test_bad_preview_never_installs(self):
        for reply in (
            subprocess.CompletedProcess([], 1, receipt("preview"), ""),
            subprocess.CompletedProcess([], 0, receipt("preview", bundle_hash="a" * 64), ""),
            subprocess.CompletedProcess([], 0, "", ""),
            OSError("SSH unavailable"),
        ):
            conn = MagicMock()
            conn.run.side_effect = [reply]
            with self.assertRaises(ResourceReconcileError):
                PeerMtuWorkerInstaller(conn).install()
            assert conn.run.call_count == 1

    def test_incomplete_install_is_not_retried(self):
        for reply in (
            subprocess.CompletedProcess([], 124, "", ""),
            subprocess.CompletedProcess([], 0, "partial receipt", ""),
            OSError("reply lost"),
        ):
            conn = MagicMock()
            conn.run.side_effect = [subprocess.CompletedProcess([], 0, receipt("preview"), ""), reply]
            with self.assertRaises(ResourceReconcileError):
                PeerMtuWorkerInstaller(conn).install()
            assert conn.run.call_count == 2

    def test_decoder_uses_exact_binary_stdin_and_bounds(self):
        # The child is a harmless echo program, not the actual privileged installer.
        child = "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"
        cmd = [sys.executable, "-I", "-c", DECODE_AND_INSTALL, "8", child]
        payload = b"\x00\xff\x80\n"
        result = subprocess.run(cmd, input=base64.b64encode(payload), capture_output=True, timeout=5)
        assert result.returncode == 0 and result.stdout == payload
        for invalid in (b"", b"%%", base64.b64encode(b"x" * 9), b"A" * 13):
            result = subprocess.run(cmd, input=invalid, capture_output=True, timeout=5)
            assert result.returncode != 0 and not result.stdout
