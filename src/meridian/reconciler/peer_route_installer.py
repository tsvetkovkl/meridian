"""First-install-only, standard-library artifact installer for the DEV worker.

This module is also executed standalone over authenticated SSH. It does not
enable or start a unit, reload systemd, create a journal, or modify any route.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

MAX_BUNDLE = 262144
MAX_UNIT = 16384
TEMPLATE = "netmtu-restore@.service"
WORKER_NAME = "worker.zip"
Runner = Callable[[tuple[str, ...]], str]


def checked(argv: tuple[str, ...]) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    if result.returncode:
        raise RuntimeError(f"{argv[0]} failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout


def safe_directory(path: Path, uid: int, *, private: bool = False) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != uid
        or (stat.S_IMODE(info.st_mode) != 0o700 if private else info.st_mode & 0o022)
    ):
        raise ValueError(f"Unsafe directory: {path}")
    return True


def safe_content(path: Path, uid: int, limit: int) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != uid
            or info.st_nlink != 1
            or info.st_mode & 0o022
        ):
            raise ValueError(f"Unsafe artifact: {path}")
        content = handle.read(limit + 1)
        if len(content) > limit:
            raise ValueError(f"Artifact exceeds size limit: {path}")
    return content


def fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish_absent(path: Path, content: bytes, mode: int) -> None:
    """Publish atomically without replacing an existing name, even on a race."""
    fd, name = tempfile.mkstemp(prefix=".netmtu-install-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path, follow_symlinks=False)
    finally:
        temporary.unlink(missing_ok=True)
    fsync_directory(path.parent)


def verify_payload(bundle: bytes, unit: bytes, bundle_hash: str, unit_hash: str) -> None:
    if not 0 < len(bundle) <= MAX_BUNDLE or not 0 < len(unit) <= MAX_UNIT:
        raise ValueError("Invalid artifact size.")
    if hashlib.sha256(bundle).hexdigest() != bundle_hash or hashlib.sha256(unit).hexdigest() != unit_hash:
        raise ValueError("Artifact hash mismatch.")


def check_unit_inventory(run: Runner, *, template_exists: bool) -> None:
    """No managed template from another location, instantiated unit, or enablement."""
    # A filtered list-unit-files returns exit 1 when nothing matches on
    # some systemd versions. List the inventory successfully, then filter.
    output = run(("systemctl", "list-unit-files", "--no-legend", "--no-pager"))
    if not output.strip():
        raise ValueError("Systemd unit-file inventory is empty.")
    rows = [line.split() for line in output.splitlines() if line.strip()]
    rows = [row for row in rows if row[0].startswith("netmtu-restore@")]
    if template_exists:
        if len(rows) != 1 or len(rows[0]) < 2 or rows[0][:2] != [TEMPLATE, "disabled"]:
            raise ValueError("Restore template is not the sole disabled unit; inspect systemd.")
    elif rows:
        raise ValueError("A restore unit already exists outside this installation.")
    loaded = run(("systemctl", "list-units", "--all", "--plain", "--no-legend", "--no-pager"))
    if not loaded.strip():
        raise ValueError("Systemd loaded-unit inventory is empty.")
    if any(line.split()[0].startswith("netmtu-restore@") for line in loaded.splitlines() if line.strip()):
        raise ValueError("A restore instance is already loaded; inspect systemd.")


def check_unit_links(root: Path, allowed: Path, uid: int) -> None:
    """Refuse existing overrides and dependency links, including dangling links."""
    if not safe_directory(root, uid):
        return

    def raise_walk_error(error: OSError) -> None:
        raise error

    for parent, directories, files in os.walk(root, followlinks=False, onerror=raise_walk_error):
        for name in (*directories, *files):
            path = Path(parent) / name
            if name.startswith("netmtu-restore@") and path != allowed:
                raise ValueError(f"Existing restore unit link or override: {path}")


def install_artifacts(
    bundle: bytes,
    unit: bytes,
    *,
    worker_dir: Path,
    unit_dir: Path,
    runtime_unit_dir: Path,
    state_dir: Path,
    uid: int,
    run: Runner,
    apply: bool,
) -> tuple[bool, bool]:
    """Return which files were missing. Existing matching bytes are never overwritten."""
    if not safe_directory(worker_dir.parent, uid) or not safe_directory(unit_dir, uid):
        raise ValueError("Required installation directories are unavailable.")
    worker_exists = safe_directory(worker_dir, uid)
    worker_path = worker_dir / WORKER_NAME
    unit_path = unit_dir / TEMPLATE
    have_bundle = safe_content(worker_path, uid, MAX_BUNDLE) if worker_exists else None
    have_unit = safe_content(unit_path, uid, MAX_UNIT)
    if have_bundle is not None and have_bundle != bundle:
        raise ValueError("Different worker already installed; upgrade is not supported.")
    if have_unit is not None and have_unit != unit:
        raise ValueError("Different restore unit already installed; upgrade is not supported.")
    unit_missing = have_unit is None
    bundle_missing = have_bundle is None
    if safe_directory(state_dir, uid, private=True) and any(state_dir.iterdir()):
        raise ValueError("Existing managed route state; first-install workflow refuses.")
    check_unit_links(unit_dir, unit_path, uid)
    check_unit_links(runtime_unit_dir, unit_path, uid)
    check_unit_inventory(run, template_exists=not unit_missing)
    if not apply:
        return bundle_missing, unit_missing

    if not worker_exists:
        worker_dir.mkdir(mode=0o700)
        fsync_directory(worker_dir.parent)
    if bundle_missing:
        publish_absent(worker_path, bundle, 0o600)
    if unit_missing:
        publish_absent(unit_path, unit, 0o644)
    if safe_content(worker_path, uid, MAX_BUNDLE) != bundle or safe_content(unit_path, uid, MAX_UNIT) != unit:
        raise ValueError("Installed artifact verification failed.")
    # --help exits before worker privilege checks and before any mutation.
    run(("/usr/bin/python3", "-I", str(worker_path), "--help"))
    run(("systemd-analyze", "verify", str(unit_path)))
    check_unit_links(unit_dir, unit_path, uid)
    check_unit_links(runtime_unit_dir, unit_path, uid)
    check_unit_inventory(run, template_exists=True)
    return bundle_missing, unit_missing


def main() -> int:
    if os.geteuid() != 0 or sys.version_info < (3, 10):
        raise SystemExit("Root and Python 3.10+ required.")
    if len(sys.argv) != 5 or sys.argv[1] not in ("preview", "install"):
        raise SystemExit("Invalid installation arguments.")
    if not Path("/run/systemd/system").is_dir():
        raise SystemExit("A running systemd host is required.")
    for tool in ("ip", "ping", "systemctl", "systemd-run", "systemd-analyze"):
        if not shutil.which(tool):
            raise SystemExit(f"Required tool not found: {tool}")
    mode, bundle_hash, unit_hash, unit_text = sys.argv[1:]
    data = sys.stdin.buffer.read(MAX_BUNDLE + 1)
    unit = unit_text.encode()
    try:
        verify_payload(data, unit, bundle_hash, unit_hash)
        bundle_missing, unit_missing = install_artifacts(
            data, unit,
            worker_dir=Path("/usr/lib/netmtu"),
            unit_dir=Path("/etc/systemd/system"),
            runtime_unit_dir=Path("/run/systemd/system"),
            state_dir=Path("/var/lib/netmtu"),
            uid=0,
            run=checked,
            apply=mode == "install",
        )
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Worker {mode} refused or incomplete: {exc}", file=sys.stderr)
        return 1
    prefix = "Will install" if mode == "preview" else "Installed"
    print(f"Worker bundle: {prefix if bundle_missing else 'unchanged'}; sha256={bundle_hash}")
    print(f"Restore template: {prefix if unit_missing else 'unchanged'}; sha256={unit_hash}")
    print("Restore instances: none; no unit enabled or started. No route changes.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
