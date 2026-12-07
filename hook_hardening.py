#!/usr/bin/env python3
"""Harden the example hook script ilink-watch.sh (text-only).

Usage:
    python3 hook_hardening.py /path/to/ilink-watch.sh

- Reads the file as text, applies regex replacements, writes back.
- Never runs the hook, never logs in, never touches the network.
- Backs up the original to ilink-watch.sh.bak-hardened, but only
  after every patch has succeeded in memory (E-02): a failed run
  leaves no backup behind and never blocks a retry.
- Prints PATCHED / SKIPPED for every patch. Any SKIPPED means:
  stop, inspect the upstream file by hand, do not install.

Findings addressed (see AUDIT.md):
- H1: the POLL_ERROR branch logs the first 200 bytes of poll output
  to poll.log. That output can be a JSON batch containing message
  text, so chat content leaks into a log file. Replace with a
  redacted line that records only that a poll failed.
- H2: the script runs `python3 ${ILINK_CLIENT:-$BRIDGE/ilink.py}`.
  ILINK_CLIENT is an environment variable: if it is set to an
  arbitrary path, the hook executes that file instead of the bridge.
  This script does NOT change that behaviour (the variable is part
  of the upstream design), but it adds a guard comment + a check
  that is printed at the top of the patched file: only set
  ILINK_CLIENT to a path you wrote yourself. The actual enforcement
  is in the README: unset ILINK_CLIENT unless you need it.
"""
import hashlib
import os
import re
import shutil
import sys
from pathlib import Path

PATCHES = [
    (
        "H1-redact-poll-log",
        # Upstream (ilink-watch.sh, POLL_ERROR branch): logs raw poll
        # output, first 200 bytes, into poll.log.
        re.compile(r"echo \"\[.*?\]\s*\$\(printf '%s'.*?head -c 200.*?>>.*?POLLLOG.*?\""),
        'echo "[$(now)] POLL_ERROR: poll failed (output redacted, see stderr)" >> "$POLLLOG"',
    ),
]


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python3 hook_hardening.py /path/to/ilink-watch.sh")
        return 2
    path = Path(sys.argv[1])
    if not path.is_file():
        print(f"not found: {path}")
        return 1
    try:
        text = path.read_text(encoding="utf-8")  # strict: never silently replace bytes (R5-M15)
    except UnicodeDecodeError:
        print("refusing: hook script is not valid UTF-8")
        return 1
    if "# HARDENED: do not set ILINK_CLIENT" in text:
        print("refusing: hook script already looks hardened")
        return 1
    failed = []
    for name, pattern, replacement in PATCHES:
        # E-01 (hook twin): require exactly one match. subn(count=1)
        # used to silently patch only the first copy if a similar
        # echo line appeared twice, then report PATCHED.
        total = len(pattern.findall(text))
        if total == 1:
            text, n = pattern.subn(replacement, text, count=1)
            print(f"PATCHED: {name}")
        elif total == 0:
            print(f"SKIPPED: {name} pattern not found - STOP, inspect by hand")
            failed.append(name)
        else:
            print(f"SKIPPED: {name} pattern occurs {total} times (expected 1) - STOP, inspect by hand")
            failed.append(name + "-ambiguous")
    if failed:
        print(f"FAILED patches: {', '.join(failed)} - original file NOT written, no backup created")
        return 1
    # H2 (R5-M15): actually write the ILINK_CLIENT / HATCH_HOOK_RUNTIME
    # guard comment into the patched file, instead of only printing it.
    text = ("# HARDENED: do not set ILINK_CLIENT or HATCH_HOOK_RUNTIME to a path\n"
            "# you did not write yourself; both are executed as code. Unset them\n"
            "# unless you need them. See AUDIT.md V13 / R5-V36.\n" + text)
    # E-02: backup only now, after in-memory success. The old order
    # (backup first) left a backup behind on every failed run, and
    # the unconditional "backup already exists" refusal then blocked
    # any retry until the operator moved the backup away by hand.
    backup = path.with_name("ilink-watch.sh.bak-hardened")
    if backup.exists():
        if _sha256(backup) != _sha256(path):
            print(f"refusing: backup {backup} already exists with different content; move it away first")
            return 1
        print(f"backup already exists (identical): {backup}")
    else:
        shutil.copy2(path, backup)
        print(f"backup: {backup}")
    try:
        orig_mode = path.stat().st_mode & 0o777
    except OSError:
        orig_mode = 0o644
    tmp = path.with_name(f"ilink-watch.sh.tmp-hardened-{os.getpid()}")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, orig_mode)  # B7-02: keep the original mode; without this a 0755 hook script becomes 0644 and can no longer execute
        fd = os.open(tmp, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except OSError as _e:
        try:
            tmp.unlink()
        except OSError:
            pass
        print(f"FAILED: could not write patched file: {_e} - original file NOT written")
        return 1
    # E-07: post-write verification: re-read the file and check the
    # H1 replacement is there and the leaky echo is gone. On failure
    # restore the backup instead of leaving a bad hook script.
    # (E-04: the old second `if failed:` check after os.replace was
    # dead code -- failed is always empty here -- and is removed.)
    written = path.read_text(encoding="utf-8")
    if ('POLL_ERROR: poll failed (output redacted, see stderr)' not in written
            or PATCHES[0][1].search(written) is not None):
        print("FAILED: post-write verification failed - restoring backup")
        shutil.copy2(backup, path)
        return 1
    print("OK: hook patches applied and verified. Verify with: bash -n ilink-watch.sh")
    print("NOTE: H2 ILINK_CLIENT env-var execution is NOT changed by this script; unset it unless you need it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
