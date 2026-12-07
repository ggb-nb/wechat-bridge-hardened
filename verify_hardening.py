#!/usr/bin/env python3
"""Runtime self-check for the hardened WeChat bridge (U4-01).

Upstream `update-to` replaces ilink.py wholesale. Before this
module existed, an update silently wiped every hardening patch and
nobody found out until the next audit -- the bridge kept running,
unhardened, looking normal. This module is the alarm for that:

    python3 verify_hardening.py /path/to/bridge [--data-dir /path/to/data]

Exit 0 = VERIFY_OK (all critical markers present).
Exit 1 = VERIFY_FAILED (something was wiped or never applied):
  print the problems, STOP the bridge, do NOT send any message,
  and paste the alarm text into the MAIN Muse chat (see
  alarm_text()). Recovery is in the alarm: restore the
  ilink.py.bak-hardened backup (move it back, re-run
  apply_hardening.py) or re-patch from a clean 1.3.2 copy.

What is checked (all read-only, nothing is executed):
- ilink.py: VERSION == "1.3.2.1", HARDENED_BUILD == "hardened",
  HARDENED_PATCHES covers P1-P22, and the patch markers for at
  least P1 (hash forced), P2 (redirect allowlist), P6 (media URL
  allowlist), P18 (tag allowlist), P20 (no cross-host redirect),
  P21 (ledger TTL), P22 (release-notes excerpt removed).
- AGENTS.md in the bridge dir, if present: must contain the
  hardened contract markers (binding 300s, load_primary_owner_id,
  "确认绑定"); an upstream AGENTS.md means the contract was wiped
  even if the code survived.
- Hook script ilink-watch.sh, if present: must contain the H1
  redaction marker.
- Hook manifest (hardening_manifest.json), if present: hook script
  hashes must match it (V01b mitigation).
- Data dir permissions, via session_crypto.check_data_dir_permissions.
- Session wiring: plaintext session.json still present while an
  encrypted copy exists is a warning; plaintext-only (never wired)
  is a warning, not a failure -- the bridge can still run, just
  unencrypted (D2-01).
- Platform: fcntl must be available on Linux (B03: without it the
  driver/ledger locks silently do nothing).
- ILINK_CLIENT must not point outside the bridge dir (V13).
- Stale chatlog archives (>90 days) are reported as warnings
  (R5-48), not failures: deleting chat history needs the owner's
  say-so, the checker never deletes anything.

This file is our own code. It never imports or runs the bridge.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

EXPECTED_VERSION = "1.3.2.1"
EXPECTED_PATCHES = "P1-P22"

# (marker text, patch id, why it matters)
CRITICAL_MARKERS = [
    ('VERSION = "1.3.2.1"', "PV-version-bump", "version must be 1.3.2.1, not 1.3.2 (wiped) or 1.3.3 (collision)"),
    ('HARDENED_BUILD = "hardened"', "PV-version-bump", "hardened marker missing"),
    ('HARDENED_PATCHES = "P1-P22"', "PV-version-bump", "patch set marker missing or stale"),
    ("UPDATE_FAILED:verify:hash_missing", "P1", "update without hash must be refused"),
    ("idc-\\d+\\.weixin\\.qq\\.com", "P2", "login redirect allowlist missing"),
    ("MEDIA_ERROR:full_url host not allowed", "P6", "media URL allowlist missing"),
    ("tag charset allowlist", "P18", "update tag allowlist missing"),
    ("_NoCrossHostRedirect", "P20", "cross-host redirect guard missing"),
    ("SEND_LEDGER_TTL = 7 * 86400", "P21", "send ledger TTL still 1 day"),
    ('excerpt = ""  # hardened', "P22", "release-notes excerpt still pushed to WeChat"),
    ("secrets.randbits", "P9", "predictable random ids still in use"),
    ("QUOTE_CACHE_TTL = 7 * 86400", "P10", "quote cache retention still 30 days"),
    ("SEEN_CAP = 5000", "P11", "seen-id dedupe cap still 500"),
]

CONTRACT_MARKERS = [
    "300",
    "load_primary_owner_id",
    "确认绑定",
]

HOOK_MARKER = "POLL_ERROR: poll failed (output redacted, see stderr)"


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def verify_hardening(bridge_dir: str, data_dir: str | None = None):
    """Return (ok, problems, warnings, report).

    ok is False when any CRITICAL marker is missing, the version is
    wrong, or the contract was wiped. Warnings do not fail the check
    but must be shown to the owner (session not wired, stale chatlogs,
    no hook manifest, missing backup)."""
    bridge = Path(bridge_dir)
    data = Path(data_dir) if data_dir else bridge / "data"
    problems: list[str] = []
    warnings: list[str] = []
    report: dict = {"bridge_dir": str(bridge), "data_dir": str(data)}

    ilink = bridge / "ilink.py"
    if not ilink.is_file():
        problems.append(f"ilink.py not found in {bridge} (cannot verify anything)")
        return False, problems, warnings, report
    try:
        text = ilink.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        problems.append("ilink.py is not valid UTF-8; refusing to trust it")
        return False, problems, warnings, report
    report["ilink_sha256"] = _sha256(ilink)
    for marker, patch, why in CRITICAL_MARKERS:
        if marker not in text:
            problems.append(f"{patch}: missing marker {marker!r} ({why}) -- hardening wiped or never applied")
    if 'VERSION = "1.3.2"' in text and EXPECTED_VERSION not in text:
        problems.append("VERSION is still 1.3.2: this file was never patched, or an update replaced it")

    agents = bridge / "AGENTS.md"
    if agents.is_file():
        try:
            atext = agents.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            problems.append("AGENTS.md is not valid UTF-8")
            atext = ""
        missing = [m for m in CONTRACT_MARKERS if m not in atext]
        if missing:
            problems.append(f"AGENTS.md is the upstream contract, not AGENTS-hardened.md (missing: {', '.join(missing)}) -- replace it with AGENTS-hardened.md before starting")
    else:
        warnings.append("no AGENTS.md in bridge dir; make sure the worker reads AGENTS-hardened.md, not the upstream contract")

    hook = bridge / "examples" / "muse-hook" / "ilink-watch.sh"
    if not hook.is_file():
        hook = bridge / "ilink-watch.sh"
    if hook.is_file():
        try:
            htext = hook.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            problems.append(f"{hook} is not valid UTF-8")
            htext = ""
        if HOOK_MARKER not in htext:
            problems.append(f"hook script {hook} lacks the H1 log-redaction marker -- poll.log may leak message text")
        manifest = bridge / "hardening_manifest.json"
        if manifest.is_file():
            try:
                m = json.loads(manifest.read_text(encoding="utf-8"))
                expected = (m.get("files") or {}).get(hook.name) or (m.get("files") or {}).get(str(hook))
                if expected and expected != _sha256(hook):
                    problems.append(f"hook script {hook} hash does not match hardening_manifest.json -- it was changed after patching; review the diff before starting")
            except Exception as e:
                warnings.append(f"hardening_manifest.json unreadable ({e}); hook hash not verified")
        else:
            warnings.append("no hardening_manifest.json: hook scripts have no recorded hash (V01b); review hook diffs by hand before every update")
    else:
        warnings.append("no ilink-watch.sh found in bridge dir; hook check skipped")

    # Platform + environment (B03, V13).
    try:
        import fcntl  # noqa: F401
    except ImportError:
        problems.append("fcntl is unavailable on this platform: driver/ledger locks silently do nothing (B03); do not run the bridge here")
    client = os.environ.get("ILINK_CLIENT", "")
    if client:
        try:
            cpath = Path(client).resolve()
            if not str(cpath).startswith(str(bridge.resolve()) + os.sep):
                problems.append(f"ILINK_CLIENT points outside the bridge dir ({client}); the hook would execute an arbitrary file (V13) -- unset it first")
        except OSError:
            problems.append(f"ILINK_CLIENT cannot be resolved ({client}); unset it first")

    # Backup presence (B09): a failed/missing backup is a warning,
    # not a failure -- the bridge can run, it just cannot roll back.
    backups = sorted(bridge.glob("ilink.py.bak-*"))
    if not backups:
        warnings.append("no ilink.py.bak-* backup in bridge dir; keep one hardened backup outside the bridge dir (see WIRING.md §6)")
    report["backups"] = [b.name for b in backups]

    # Data dir permissions + session wiring (D2-01, P3).
    if data.exists():
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import session_crypto as sc
            for prob in sc.check_data_dir_permissions(str(data)):
                problems.append(f"permissions: {prob}")
            enc = data / "session.json.enc"
            plain = data / "session.json"
            if plain.exists() and enc.exists():
                warnings.append("plaintext session.json still on disk alongside session.json.enc: migrate first, verify is_wired(), then delete the plaintext (D2-01)")
            elif plain.exists():
                warnings.append("session is plaintext only (never wired to encryption); run wire_session_store() before relying on P3")
            # R5-48: stale chatlog archives are a warning, never auto-deleted.
            import time as _time
            stale = [p.name for p in data.glob("chatlog-*.md")
                     if _time.time() - p.stat().st_mtime > 90 * 86400]
            if stale:
                warnings.append(f"chatlog archives older than 90 days (R5-48, owner must confirm deletion): {', '.join(stale[:5])}")
        except Exception as e:
            warnings.append(f"permission/session check could not run ({e}); check the data dir by hand")
    else:
        warnings.append(f"data dir {data} does not exist yet (fresh deploy?)")

    ok = not problems
    report["problems"] = problems
    report["warnings"] = warnings
    return ok, problems, warnings, report


def alarm_text(problems, bridge_dir: str) -> str:
    """Main-chat alarm (Chinese). Paste this, do not summarise it away:
    the owner must see exactly what was wiped and how to recover."""
    lines = [
        "微信桥自检没通过，我已经停下了，什么都没发。",
        f"桥目录：{bridge_dir}",
        "发现的问题：",
    ]
    for p in problems:
        lines.append(f"- {p}")
    lines += [
        "恢复方法（二选一）：",
        "1. 把 ilink.py.bak-hardened 备份移回 ilink.py，重新跑 apply_hardening.py，跑完再跑一次 verify_hardening.py，全部通过再启动。",
        "2. 拿一份干净的 1.3.2 原版 ilink.py，重新跑 apply_hardening.py 全套补丁，再跑 verify_hardening.py。",
        "在自检通过之前不要启动轮询，不要扫码登录，不要让任何人发消息给机器人。",
    ]
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Verify the hardened WeChat bridge is still hardened (U4-01)")
    ap.add_argument("bridge_dir", help="directory holding ilink.py")
    ap.add_argument("--data-dir", default="", help="data dir (default: <bridge_dir>/data)")
    ap.add_argument("--prune-backups", action="store_true",
                    help="also prune old .bak-* files, keeping the newest one (B09)")
    args = ap.parse_args(argv)
    ok, problems, warnings, report = verify_hardening(args.bridge_dir, args.data_dir or None)
    if args.prune_backups:
        pruned = prune_backups(args.bridge_dir)
        print(f"pruned backups: {pruned}")
    if ok:
        print("VERIFY_OK")
    else:
        print("VERIFY_FAILED")
        print(alarm_text(problems, args.bridge_dir))
    for w in warnings:
        print(f"WARNING: {w}")
    return 0 if ok else 1


def prune_backups(bridge_dir: str) -> int:
    """B09: keep only the newest .bak-* file, delete older ones.

    Safety: never delete the only backup; never delete anything
    unless the current ilink.py passes verification (a wiped bridge
    must not destroy its own rollback path); .bak-hardened is the
    pre-patch 1.3.2 copy and counts like any other backup here --
    WIRING.md says to move it OUT of the bridge dir, so if it is
    still here it is the newest by mtime and is kept.
    Returns how many files were deleted."""
    bridge = Path(bridge_dir)
    ok, _problems, _warnings, _report = verify_hardening(bridge_dir)
    if not ok:
        return 0
    backups = sorted(bridge.glob("ilink.py.bak-*"), key=lambda p: p.stat().st_mtime)
    if len(backups) <= 1:
        return 0
    removed = 0
    for old in backups[:-1]:
        try:
            old.unlink()
            removed += 1
        except OSError:
            pass
    return removed


if __name__ == "__main__":
    raise SystemExit(main())
