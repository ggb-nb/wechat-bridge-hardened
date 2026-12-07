#!/usr/bin/env python3
"""Wire encrypted sessions into a patched ilink.py (D2-01, opt-in).

Upstream ilink.py's load_session()/save_session() read and write
plaintext session.json. The encryption module (session_crypto.py)
existed, but nothing in the bridge ever called it -- so encrypting
the file on disk changed nothing. This script swaps those two
functions for encrypted versions (Fernet, key from
ILINK_SESSION_KEY / ILINK_SESSION_KEY_FILE, never a plaintext
fallback):

- load_session(): reads session.json.enc ONLY. No .enc file -> {}
  (not logged in). No key -> RuntimeError (fail closed, the bridge
  stops instead of silently falling back to plaintext).
- save_session(): writes session.json.enc ONLY, atomically at 0600;
  refuses an empty session or one without bot_token.

Usage:
    python3 patch_session_wiring.py /path/to/ilink.py

- Text-only patching, like apply_hardening.py: backup first
  (ilink.py.bak-session-wiring, never overwritten), fail closed
  (any anchor missing/ambiguous -> refuse, original untouched),
  py_compile the result before writing, re-read and verify the
  markers afterwards.
- Run this AFTER apply_hardening.py (the input must already be the
  hardened 1.3.2.1 file; a plain 1.3.2 or an already-wired file is
  refused).
- After wiring, run migrate_session() (session_crypto) to move the
  existing plaintext token into the .enc file, check
  EncryptedSessionStore.is_wired(), and ONLY THEN delete the
  plaintext session.json. Before wiring, the plaintext file is the
  only login the bridge has -- deleting it first logs the bridge out.

Anchor honesty: the load_session/save_session anchors below are
taken from the v1.3.2 text read in the audit (browser read-only).
If they do not match the file in front of you, the script refuses
(SKIPPED) instead of guessing -- that is the correct outcome, and
the wiring stays manual (use EncryptedSessionStore in your own
worker code instead).
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

LOAD_ANCHOR = '''def load_session():
    if os.path.exists(SESSION_FILE):
        try:
            with open(SESSION_FILE) as f:
                data = json.load(f)
        except Exception as e:
            # Same rule as load_contacts: a corrupt session file degrades
            # to "not logged in" (the caller's NO_TOKEN path) instead of
            # crashing the command with a traceback.
            print(f"WARNING: corrupt session file {SESSION_FILE}: {e}; "
                  "treating as empty", file=sys.stderr, flush=True)
            return {}
        return data if isinstance(data, dict) else {}
    return {}'''

LOAD_NEW = '''def load_session():
    # hardened P19 (D2-01): encrypted session only; never read
    # plaintext session.json. No .enc file -> not logged in. No key
    # -> fail closed (raise), never fall back to plaintext.
    import json as _json
    import os as _os
    from pathlib import Path as _Path
    _enc = _Path(SESSION_FILE + ".enc")
    if not _enc.exists():
        return {}
    _key = _os.environ.get("ILINK_SESSION_KEY", "").strip()
    if not _key:
        _kf = _os.environ.get("ILINK_SESSION_KEY_FILE", "").strip()
        if _kf:
            _key = _Path(_kf).read_text(encoding="utf-8").strip()
    if not _key:
        raise RuntimeError("ILINK_SESSION_KEY is not set; refusing to load session (hardened P19)")
    from cryptography.fernet import Fernet as _Fernet
    try:
        _data = _json.loads(_Fernet(_key.encode()).decrypt(_enc.read_bytes()).decode())
    except Exception as _e:
        print(f"WARNING: corrupt encrypted session file {SESSION_FILE}.enc: {_e}; "
              "treating as empty", file=sys.stderr, flush=True)
        return {}
    return _data if isinstance(_data, dict) else {}'''

SAVE_ANCHOR = '''def save_session(s):
    os.makedirs(BRIDGE, exist_ok=True)
    _atomic_write(SESSION_FILE, lambda f: json.dump(s, f))'''

SAVE_NEW = '''def save_session(s):
    # hardened P19 (D2-01): encrypted session only; never write
    # plaintext session.json.
    import json as _json
    import os as _os
    from pathlib import Path as _Path
    if not s or not isinstance(s, dict) or not s.get("bot_token"):
        raise ValueError("refusing to save empty session (no bot_token, hardened P19)")
    _key = _os.environ.get("ILINK_SESSION_KEY", "").strip()
    if not _key:
        _kf = _os.environ.get("ILINK_SESSION_KEY_FILE", "").strip()
        if _kf:
            _key = _Path(_kf).read_text(encoding="utf-8").strip()
    if not _key:
        raise RuntimeError("ILINK_SESSION_KEY is not set; refusing to save session (hardened P19)")
    from cryptography.fernet import Fernet as _Fernet
    _token = _Fernet(_key.encode()).encrypt(_json.dumps(s).encode())
    os.makedirs(BRIDGE, exist_ok=True)
    _enc = _Path(SESSION_FILE + ".enc")
    _tmp = _enc.with_name(f"{_enc.name}.tmp-{_os.getpid()}")
    _tmp.write_bytes(b"")
    _os.chmod(_tmp, 0o600)
    _tmp.write_bytes(_token)
    _os.replace(_tmp, _enc)'''


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        print("usage: python3 patch_session_wiring.py /path/to/ilink.py")
        return 2
    path = Path(argv[0])
    if not path.is_file() or path.name != "ilink.py":
        print(f"refusing: expected a file named ilink.py, got {path}")
        return 1
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        print("refusing: input is not valid UTF-8")
        return 1
    if 'VERSION = "1.3.2.1"' not in text or 'HARDENED_BUILD = "hardened"' not in text:
        print("refusing: input is not the hardened 1.3.2.1 file; run apply_hardening.py first")
        return 1
    if "hardened P19" in text:
        print("refusing: session wiring already applied")
        return 1
    failed = []
    for name, old, new in (("P19-load-session", LOAD_ANCHOR, LOAD_NEW),
                           ("P19-save-session", SAVE_ANCHOR, SAVE_NEW)):
        n = text.count(old)
        if n == 1:
            text = text.replace(old, new, 1)
            print(f"PATCHED: {name}")
        elif n == 0:
            print(f"SKIPPED: {name} pattern not found - STOP, do not install")
            failed.append(name)
        else:
            print(f"SKIPPED: {name} pattern occurs {n} times (expected 1) - STOP")
            failed.append(name + "-ambiguous")
    if failed:
        print(f"FAILED: {', '.join(failed)} - original file NOT written, no backup created")
        return 1
    # Compile-check the patched text in memory before touching disk.
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(text)
        tmp_name = f.name
    try:
        r = subprocess.run([sys.executable, "-m", "py_compile", tmp_name],
                           capture_output=True, timeout=30)
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
    if r.returncode != 0:
        print("FAILED: patched file does not compile - original NOT written")
        print(r.stderr.decode("utf-8", "replace")[:500])
        return 1
    backup = path.with_name("ilink.py.bak-session-wiring")
    if backup.exists():
        print(f"refusing: backup {backup} already exists; move it away first")
        return 1
    shutil.copy2(path, backup)
    print(f"backup: {backup}")
    try:
        orig_mode = path.stat().st_mode & 0o777
    except OSError:
        orig_mode = 0o644
    tmp = path.with_name(f"ilink.py.tmp-wiring-{os.getpid()}")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, orig_mode)
        os.replace(tmp, path)
    except OSError as e:
        try:
            tmp.unlink()
        except OSError:
            pass
        print(f"FAILED: could not write patched file: {e}")
        return 1
    written = path.read_text(encoding="utf-8")
    if "hardened P19" not in written or "SESSION_FILE + \".enc\"" not in written:
        print("FAILED: post-write verification failed - restoring backup")
        shutil.copy2(backup, path)
        return 1
    print("OK: session wiring applied. Next: migrate_session(), check is_wired(), then delete plaintext session.json.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
