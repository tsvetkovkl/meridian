"""Installation publishes inactive reviewed bytes only; never routes or units."""

from __future__ import annotations

import hashlib
import os
import shlex
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from meridian.reconciler.peer_route_installer import (
    TEMPLATE,
    WORKER_NAME,
    install_artifacts,
    publish_absent,
    verify_payload,
)
from meridian.reconciler.peer_route_worker_bundle import worker_bundle
from meridian.reconciler.peer_route_worker_contract import RESTORE_UNIT

BUNDLE = worker_bundle()
UNIT = RESTORE_UNIT.encode()


class TestPeerRouteInstaller(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.lib = self.root / "lib"
        self.units = self.root / "units"
        self.runtime = self.root / "runtime"
        self.state = self.root / "state"
        for path in (self.lib, self.units, self.runtime):
            path.mkdir(mode=0o700)
        self.worker = self.lib / "netmtu"
        self.bundle = self.worker / WORKER_NAME
        self.unit = self.units / TEMPLATE
        self.commands: list[tuple[str, ...]] = []
        self.inventory_override: str | None = None
        self.loaded = ""
        self.fail_verification = False

    def run_command(self, argv: tuple[str, ...]) -> str:
        self.commands.append(argv)
        if argv[:2] == ("systemctl", "list-unit-files"):
            if self.inventory_override is not None:
                return self.inventory_override
            return "ssh.service enabled enabled\n" + (f"{TEMPLATE} disabled enabled\n" if self.unit.exists() else "")
        if argv[:2] == ("systemctl", "list-units"):
            return "ssh.service loaded active running\n" + self.loaded
        if argv[0] == "systemd-analyze":
            if self.fail_verification:
                raise RuntimeError("failed verify")
            assert argv == ("systemd-analyze", "verify", str(self.unit))
            return ""
        if argv[0] == "/usr/bin/python3":
            assert argv == ("/usr/bin/python3", "-I", str(self.bundle), "--help")
            return ""
        raise AssertionError(f"Unexpected command: {argv}")

    def install(self, *, apply: bool = True) -> tuple[bool, bool]:
        return install_artifacts(
            BUNDLE, UNIT, worker_dir=self.worker, unit_dir=self.units, runtime_unit_dir=self.runtime,
            state_dir=self.state, uid=os.geteuid(), run=self.run_command, apply=apply,
        )

    def test_preview_changes_nothing(self) -> None:
        assert self.install(apply=False) == (True, True)
        assert not self.worker.exists()
        assert not self.unit.exists()
        assert not self.state.exists()
        assert all(argv[0] == "systemctl" for argv in self.commands)

    def test_install_exact_bytes_and_no_enabled_units(self) -> None:
        assert self.install() == (True, True)
        assert self.bundle.read_bytes() == BUNDLE
        assert self.unit.read_bytes() == UNIT
        assert stat.S_IMODE(self.bundle.stat().st_mode) == 0o600
        assert stat.S_IMODE(self.unit.stat().st_mode) == 0o644
        assert stat.S_IMODE(self.worker.stat().st_mode) == 0o700
        assert not self.state.exists()
        assert all(argv[:2] not in (("systemctl", "enable"), ("systemctl", "start")) for argv in self.commands)
        original = (self.bundle.stat().st_ino, self.unit.stat().st_ino)
        assert self.install() == (False, False)
        assert original == (self.bundle.stat().st_ino, self.unit.stat().st_ino)

    def test_different_worker_or_unit_is_never_overwritten(self) -> None:
        self.worker.mkdir(mode=0o700)
        self.bundle.write_bytes(b"foreign")
        with self.assertRaises(ValueError):
            self.install()
        assert self.bundle.read_bytes() == b"foreign"
        assert not self.unit.exists()
        self.bundle.unlink()
        self.unit.write_bytes(b"foreign")
        with self.assertRaises(ValueError):
            self.install()
        assert self.unit.read_bytes() == b"foreign"
        assert not self.bundle.exists()

    def test_symlink_or_insecure_artifact_refuses(self) -> None:
        self.worker.mkdir(mode=0o700)
        target = self.root / "target"
        target.write_bytes(BUNDLE)
        self.bundle.symlink_to(target)
        with self.assertRaises(OSError):
            self.install()
        assert target.read_bytes() == BUNDLE
        self.bundle.unlink()
        self.bundle.write_bytes(BUNDLE)
        self.bundle.chmod(0o666)
        with self.assertRaises(ValueError):
            self.install()
        assert not self.unit.exists()

    def test_existing_journal_prevents_first_install(self) -> None:
        self.state.mkdir(mode=0o700)
        (self.state / "198.51.100.20.json").write_text("existing")
        with self.assertRaises(ValueError):
            self.install()
        assert not self.worker.exists()

    def test_existing_instance_or_override_refuses(self) -> None:
        self.inventory_override = "netmtu-restore@198.51.100.20.service enabled enabled\n"
        with self.assertRaises(ValueError):
            self.install()
        self.inventory_override = None
        self.loaded = "netmtu-restore@198.51.100.20.service loaded active exited\n"
        with self.assertRaises(ValueError):
            self.install()
        self.loaded = ""
        wants = self.units / "multi-user.target.wants"
        wants.mkdir()
        (wants / "netmtu-restore@198.51.100.20.service").symlink_to(self.unit)
        with self.assertRaises(ValueError):
            self.install()
        assert not self.worker.exists()

    def test_runtime_override_refuses(self) -> None:
        (self.runtime / (TEMPLATE + ".d")).mkdir()
        with self.assertRaises(ValueError):
            self.install()
        assert not self.bundle.exists()

    def test_failed_verification_can_be_rechecked_without_overwrite(self) -> None:
        self.fail_verification = True
        with self.assertRaises(RuntimeError):
            self.install()
        original = (self.bundle.stat().st_ino, self.unit.stat().st_ino)
        self.fail_verification = False
        assert self.install() == (False, False)
        assert original == (self.bundle.stat().st_ino, self.unit.stat().st_ino)

    def test_partial_install_resumes_without_replacing_bundle(self) -> None:
        self.worker.mkdir(mode=0o700)
        self.bundle.write_bytes(BUNDLE)
        before = self.bundle.stat().st_ino
        assert self.install() == (False, True)
        assert self.bundle.stat().st_ino == before

    def test_link_publish_refuses_existing_target(self) -> None:
        self.unit.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            publish_absent(self.unit, UNIT, 0o644)
        assert self.unit.read_bytes() == b"existing"
        assert list(self.units.iterdir()) == [self.unit]

    def test_checksum_mismatch_before_install(self) -> None:
        digest = hashlib.sha256(BUNDLE).hexdigest()
        unit_digest = hashlib.sha256(UNIT).hexdigest()
        verify_payload(BUNDLE, UNIT, digest, unit_digest)
        with self.assertRaises(ValueError):
            verify_payload(BUNDLE + b"x", UNIT, digest, unit_digest)
        with self.assertRaises(ValueError):
            verify_payload(BUNDLE, UNIT + b"x", digest, unit_digest)

    def test_unavailable_systemd_evidence_does_not_imply_absence(self) -> None:
        with patch.object(self, "run_command", side_effect=RuntimeError("no bus")):
            with self.assertRaises(RuntimeError):
                self.install()
        assert not self.worker.exists()


    def test_empty_inventory_is_not_available_evidence(self) -> None:
        self.inventory_override = ""
        with self.assertRaises(ValueError):
            self.install()
        assert not self.worker.exists()

    def test_ssh_entrypoint_transfers_reviewed_bytes_and_default_preview(self) -> None:
        from scripts import peer_mtu_install

        for flag, mode in (([], "preview"), (["--install"], "install")):
            with (
                patch.object(sys, "argv", ["peer_mtu_install.py", "root@198.51.100.20", *flag]),
                patch.object(peer_mtu_install.subprocess, "run") as command,
            ):
                command.return_value.returncode = 0
                assert peer_mtu_install.main() == 0
                argv = command.call_args.args[0]
                assert argv[-2] == "root@198.51.100.20"
                remote = shlex.split(argv[-1])
                assert remote[:3] == ["/usr/bin/python3", "-I", "-c"]
                assert remote[-4] == mode
                assert remote[-3] == hashlib.sha256(BUNDLE).hexdigest()
                assert remote[-2] == hashlib.sha256(UNIT).hexdigest()
                assert remote[-1].encode() == UNIT
                assert command.call_args.kwargs["input"] == BUNDLE
