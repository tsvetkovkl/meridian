"""Build the standalone standard-library worker without installing anything."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

_FILES = (
    "diagnostics/mtu_probe.py",
    "diagnostics/peer_route_review.py",
    "reconciler/peer_route_guard.py",
    "reconciler/peer_route_journal.py",
    "reconciler/peer_route_trial.py",
    "reconciler/peer_route_worker.py",
    "reconciler/peer_route_worker_contract.py",
)


def worker_bundle() -> bytes:
    package = Path(__file__).resolve().parents[1]
    content = {
        "__main__.py": b"from meridian.reconciler.peer_route_worker import main\nraise SystemExit(main())\n",
        "meridian/__init__.py": b"",
        "meridian/diagnostics/__init__.py": b"",
        "meridian/reconciler/__init__.py": b"",
        **{f"meridian/{name}": (package / name).read_bytes() for name in _FILES},
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in sorted(content.items()):
            entry = zipfile.ZipInfo(name)
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return buffer.getvalue()
