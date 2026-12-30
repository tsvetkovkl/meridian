"""Detached, evidence-pinned retirement program; uses the installed worker unchanged."""

from meridian.diagnostics.peer_route_status import REMOTE_EVIDENCE

# Executed only in a root, detached systemd service. Keep the definition separate
# from the entry point so the exact guard can be tested without SSH or systemd.
RETIRE_GUARD = r"""
def evidence_hash(raw):
    return hashlib.sha256(json.dumps(raw, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode()).hexdigest()

def verified_restore(raw, bundle_hash, unit_hash):
    if raw["bundle"] != bundle_hash or raw["unit"] != unit_hash:
        raise ValueError("Worker or restore artifact changed")
    properties = raw["restore"]
    if not isinstance(properties, str) or len(properties) > 8192:
        raise ValueError("Restore unit evidence unavailable")
    values = {}
    for line in properties.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in values:
            raise ValueError("Invalid restore unit evidence")
        values[key] = value
    if (values.get("LoadState") != "loaded"
            or values.get("FragmentPath") != "/etc/systemd/system/netmtu-restore@.service"
            or values.get("DropInPaths") != ""
            or values.get("ActiveState") != "inactive"
            or values.get("Job") not in ("", "0")
            or values.get("NeedDaemonReload") != "no"
            or values.get("UnitFileState") not in ("enabled", "disabled")):
        raise ValueError("Restore unit changed or not inactive")
    return values

def retire_reviewed(journal, owner, source, mtu, fingerprint, approved_hash,
                    bundle_hash, unit_hash, retire):
    # Caller holds the same exclusive peer lock as stage/restore/rollback.
    peer = journal.peer
    before = collect_evidence(peer, True)
    if evidence_hash(before) != approved_hash:
        raise ValueError("Retirement evidence changed; review again")
    unit = verified_restore(before, bundle_hash, unit_hash)
    record = journal.load()
    if (record is None or before["record"] is None
            or record.encode().decode() != before["record"]
            or record.phase not in ("committed", "retiring", "failed")
            or record.owner_id != owner or record.review.source != source
            or record.review.peer != peer or record.review.mtu != mtu
            or record.review.advmss != mtu - 40 or record.review.fingerprint != fingerprint
            or record.state(json.dumps(before["routes"]), before["boot"]).value not in ("owned", "absent")):
        raise ValueError("Route no longer matches reviewed ownership")

    if unit["UnitFileState"] == "enabled":
        subprocess.run(["systemctl", "disable", "netmtu-restore@" + peer + ".service"],
                       check=True, capture_output=True, text=True, timeout=20)
    after_disable = collect_evidence(peer, True)
    disabled = verified_restore(after_disable, bundle_hash, unit_hash)
    # Only the enablement property may change. Never delete if disablement was
    # incomplete, a new boot/attempt arrived, or exact route evidence changed.
    unit["UnitFileState"] = "disabled"
    if (disabled != unit or journal.load() != record
            or any(before[key] != after_disable[key] for key in before if key != "restore")):
        raise ValueError("Restore disablement or route identity not verified")

    retire(journal, owner)
    after = collect_evidence(peer, True)
    if (verified_restore(after, bundle_hash, unit_hash) != unit
            or after["boot"] != before["boot"] or after["record"] is not None
            or after["routes"] != [] or journal.load() is not None):
        raise ValueError("Retirement not verified")
"""

REMOTE_RETIRE = REMOTE_EVIDENCE + RETIRE_GUARD + r"""
import re
if os.geteuid() != 0 or not re.fullmatch(r"[0-9a-f]{32}", os.environ.get("INVOCATION_ID", "")):
    raise SystemExit("Detached root service required")
peer, source, mtu_text, owner, fingerprint, approved_hash, bundle_hash, unit_hash = sys.argv[1:]
peer = str(ipaddress.IPv4Address(peer))
source = str(ipaddress.IPv4Address(source))
mtu = int(mtu_text)
if peer == source or not 1280 <= mtu <= 1500 or any(
        not re.fullmatch(r"[0-9a-f]{64}", value)
        for value in (owner, fingerprint, approved_hash, bundle_hash, unit_hash)):
    raise ValueError("Invalid retirement identity")
os.umask(0o077)
# Never import executable code before verifying the protected installed bundle.
bundle_path = installed / "worker.zip"
if not directory(installed, False) or digest(read(bundle_path, 262144, False)) != bundle_hash:
    raise ValueError("Installed worker changed")
sys.path.insert(0, str(bundle_path))
from meridian.reconciler.peer_route_journal import locked_peer_journal
from meridian.reconciler.peer_route_worker import retire
# The durable journal directory already exists; the boot-local lock directory
# may not yet exist following a reboot.
locks.mkdir(mode=0o700, exist_ok=True)
with locked_peer_journal(state, locks, peer) as journal:
    retire_reviewed(journal, owner, source, mtu, fingerprint, approved_hash,
                    bundle_hash, unit_hash, retire)
print("Reviewed retirement verified")
"""
