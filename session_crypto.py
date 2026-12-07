"""Session-token encryption for the hardened WeChat bridge (P3).

- Encrypts session.json with Fernet (AES-128-CBC + HMAC, via `cryptography`).
- Key comes from ILINK_SESSION_KEY (env, preferred) or ILINK_SESSION_KEY_FILE (0600 key file).
  Never put the key in the data directory, never commit it.
- This file is new code written for the hardened fork. It does not
  import or execute the original bridge.

Added in the 2026-12-07 audit:
- check_data_dir_permissions(): the upstream code creates the data
  dir with os.makedirs() (default mode 0777 & umask) and writes the
  QR image with the default 0644 mode. A 0600 session file inside a
  world-readable directory, and a world-readable QR image, are still
  leaks on a shared machine. Check and fix both here.
- secure_delete_plaintext_session(): overwriting + unlinking the old
  plain session.json after migrating to session.json.enc. Deleting
  alone leaves the token recoverable from disk slack; overwriting
  first is the honest minimum on a normal filesystem (not a
  guarantee on SSD wear-levelling -- say so in the README).
- generate_key(): one place to make a Fernet key, so installers do
  not invent their own (weak) key material.
"""
import json
import os
import sys
import threading
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


def generate_key() -> str:
    """Return a fresh Fernet key (base64 urlsafe 32 bytes)."""
    return Fernet.generate_key().decode()


def _fernet() -> Fernet:
    # A-04: the key used to come from the environment only, which every
    # child process inherits (hook scripts, bash -n checks, anything the
    # worker spawns) and which /proc/<pid>/environ exposes to the same
    # user. ILINK_SESSION_KEY_FILE is the alternative: read the key
    # from a 0600 file instead. Env wins when both are set.
    key = os.environ.get("ILINK_SESSION_KEY", "").strip()
    if not key:
        key_file = os.environ.get("ILINK_SESSION_KEY_FILE", "").strip()
        if key_file:
            kp = Path(key_file)
            try:
                if (kp.stat().st_mode & 0o777) & 0o077:
                    print(f"WARNING: key file {key_file} is readable by group/other; chmod 0600",
                          file=sys.stderr, flush=True)
                key = kp.read_text(encoding="utf-8").strip()
            except OSError as e:
                raise RuntimeError(f"cannot read ILINK_SESSION_KEY_FILE: {e}") from e
    if not key:
        raise RuntimeError("ILINK_SESSION_KEY is not set (or ILINK_SESSION_KEY_FILE is not set)")
    try:
        return Fernet(key.encode())
    except Exception as e:
        raise RuntimeError("ILINK_SESSION_KEY is not a valid Fernet key") from e


def save_session_encrypted(data_dir: str, session: dict) -> Path:
    # U4-06: never overwrite a good credential with an empty session
    if not session or not session.get("bot_token"):
        raise ValueError("refusing to save empty session (no bot_token)")
    """Atomic write (R5-M12): tmp file + chmod + os.replace, so a crash
    never leaves a half-written .enc file."""
    out = Path(data_dir) / "session.json.enc"
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out.parent, 0o700)
    except OSError as _e:
        # E-11: the old code swallowed this silently and wrote the
        # token anyway, so a failed chmod left a 0600 file in a
        # world-readable directory with no warning at all.
        print(f"WARNING: chmod data dir failed: {_e}", file=sys.stderr, flush=True)
    token = _fernet().encrypt(json.dumps(session).encode())
    tmp = out.with_name(f"{out.name}.tmp-{os.getpid()}-{threading.get_ident()}-{int(time.time() * 1000)}")  # B7-03: pid-unique tmp, not fixed ".tmp"; A-08: + thread id + ms, same-process threads must not share a tmp name
    try:
        # E-11: chmod BEFORE writing, not after: the old order wrote
        # the ciphertext into a 0644 tmp file first, then chmodded it.
        tmp.write_bytes(b"")
        os.chmod(tmp, 0o600)
        tmp.write_bytes(token)
        fd = os.open(tmp, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, out)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return out


class EncryptedSessionStore:
    """D2-01 wiring: the minimal usable encrypted session store.

    This is the consumer the encryption module was missing: upstream
    ilink.py's load_session()/save_session() read and write plaintext
    session.json, so encrypting the file on disk changed nothing --
    the bridge kept using the plaintext copy. Use this class (or the
    patch_session_wiring.py patch, which swaps the same logic into
    ilink.py) as the ONLY session access path once wired:

    - load(): reads session.json.enc ONLY. Missing file -> {} (not
      logged in). Missing key / corrupt file -> RuntimeError, never
      a silent fall back to plaintext session.json.
    - save(session): writes session.json.enc ONLY, atomically at
      0600; refuses an empty session or one without bot_token.
    - is_wired(): True only when an encrypted copy exists AND it
      round-trips through load().
    - plaintext_exists(): True while the old session.json is still
      on disk. Do NOT delete it until is_wired() is True -- before
      wiring, the plaintext file is the only login the bridge has.
    """
    def __init__(self, data_dir: str):
        self.data_dir = str(data_dir)

    def load(self) -> dict:
        return load_session_encrypted(self.data_dir)

    def save(self, session: dict) -> Path:
        return save_session_encrypted(self.data_dir, session)

    def is_wired(self) -> bool:
        try:
            session = load_session_encrypted(self.data_dir)
        except Exception:
            return False
        return bool(session and session.get("bot_token"))

    def plaintext_exists(self) -> bool:
        return (Path(self.data_dir) / "session.json").exists()

    def wiring_status(self) -> dict:
        """One dict the worker / verify_hardening can print: whether
        the store is wired, whether plaintext is still present, and
        what the operator must do next. Never prints the token."""
        wired = self.is_wired()
        plain = self.plaintext_exists()
        if wired and not plain:
            action = "wired: encrypted session in use, plaintext deleted"
        elif wired and plain:
            action = ("wired, but plaintext session.json still on disk: "
                      "run migrate_session() again (it verifies the "
                      "round-trip before deleting) or delete it by hand "
                      "only after is_wired() is True")
        elif plain:
            action = ("NOT wired: bridge still uses plaintext session.json; "
                      "run migrate_session() to encrypt it, then check "
                      "is_wired() before deleting anything")
        else:
            action = "no session at all: scan the QR code to log in first"
        return {"wired": wired, "plaintext_exists": plain, "action": action}


def wire_session_store(data_dir: str) -> dict:
    """D2-01 wiring entry point: migrate plaintext -> encrypted and
    report status. Safe to call repeatedly: if there is no plaintext
    file it only reports; if migration fails the plaintext file is
    left untouched (migrate_session raises before deleting)."""
    store = EncryptedSessionStore(data_dir)
    migrated = False
    if store.plaintext_exists() and not store.is_wired():
        migrated = migrate_session(data_dir)
    status = store.wiring_status()
    status["migrated"] = migrated
    return status


def migrate_session(data_dir: str) -> bool:
    """Encrypt -> verify decryptable -> delete plaintext, in that order.
    Returns True if a plaintext session was migrated. (R5-M12)"""
    plain = Path(data_dir) / "session.json"
    if not plain.exists():
        return False
    # A-06: never migrate (or delete) through a symlink: the plaintext
    # read and the zero-overwrite in secure_delete would follow it.
    if plain.is_symlink():
        raise RuntimeError("plain session.json is a symlink, refusing to migrate")
    # A-05: remember identity before the read; if an upstream login
    # refresh rewrites session.json mid-migration, the delete below
    # would remove the NEW token while the .enc holds the old one.
    _before = (plain.stat().st_mtime_ns, plain.stat().st_size)
    try:
        session = json.loads(plain.read_text(encoding="utf-8"))
    except Exception as e:
        # B7-13: a corrupt plaintext session used to raise a raw
        # JSONDecodeError mid-migration; fail with a clear error and
        # leave the plaintext file untouched instead.
        raise RuntimeError(f"plain session.json is corrupt, refusing to migrate: {e}") from e
    if not isinstance(session, dict):
        raise RuntimeError("plain session.json is not a JSON object, refusing to migrate")
    save_session_encrypted(data_dir, session)
    if load_session_encrypted(data_dir) != session:
        raise RuntimeError("migration verification failed: encrypted copy does not round-trip")
    _after = (plain.stat().st_mtime_ns, plain.stat().st_size)
    if _after != _before:
        raise RuntimeError("plain session.json changed during migration; plaintext kept, re-run migration")
    return secure_delete_plaintext_session(data_dir)


def load_session_encrypted(data_dir: str) -> dict:
    path = Path(data_dir) / "session.json.enc"
    if not path.exists():
        return {}
    if path.is_symlink():
        raise RuntimeError("session.json.enc is a symlink - refusing to load (X-25)")
    # A-04: the .enc file is fully read into memory before decrypting;
    # refuse an absurd size instead of letting a planted huge file
    # exhaust the process. A real encrypted session is a few KB.
    if path.stat().st_size > 1024 * 1024:
        raise RuntimeError("session file too large (>1MB), refusing to read")
    try:
        raw = _fernet().decrypt(path.read_bytes())
    except InvalidToken as e:
        raise RuntimeError("session file cannot be decrypted - wrong ILINK_SESSION_KEY?") from e
    try:
        return json.loads(raw.decode())
    except Exception as e:
        # B7-13: a truncated/corrupt .enc file decrypted but is not
        # valid JSON; report it as corruption, not a bare decode error.
        raise RuntimeError(f"session file is corrupt after decryption: {e}") from e


def check_data_dir_permissions(data_dir: str) -> list[str]:
    """Return a list of permission problems (empty = OK).

    Checks: data dir itself, session.json.enc, session.json (if it
    still exists), and any qrcode.* file in the dir.
    """
    problems: list[str] = []
    base = Path(data_dir)
    if not base.exists():
        return ["data dir does not exist"]
    mode = base.stat().st_mode & 0o777
    if mode & 0o077:
        problems.append(f"data dir mode is {oct(mode)}, expected 0700")
    for name in ("session.json.enc", "session.json", "contacts.json",
                 "quote_cache.json", "owner.json", "send_ledger.json",
                 "approval_requests.json", "rate_limit.json",
                 # B7-04: these two hold message text / binding records
                 # and were missing from the check, so a 0644
                 # digest_queue.json never raised a warning.
                 "digest_queue.json", "binding_confirmations.json",
                 # C-17: remaining privacy files -- subscription state,
                 # stranger ids, subscribe/update windows, the todo
                 # file, and plain-text chatlog (current + archives).
                 # A-07: send_audit.jsonl was missing too -- it ends in
                 # .jsonl, so neither this list nor E-12's *.json sweep
                 # ever saw it, yet it logs every send's recipient.
                 "version_notify.json", "unknown_senders.json",
                 "subscribe_ask.json", "update_offer.json",
                 "todo_today.txt", "chatlog.md", "corrections.md",
                 "send_audit.jsonl"):
        p = base / name
        if p.exists() and (p.stat().st_mode & 0o777) & 0o077:
            problems.append(f"{name} mode is {oct(p.stat().st_mode & 0o777)}, expected 0600")
    for p in list(base.glob("qrcode.*")) + list(base.glob("chatlog-*.md")):
        if (p.stat().st_mode & 0o777) & 0o077:
            problems.append(f"{p.name} mode is {oct(p.stat().st_mode & 0o777)}, expected 0600")
    # E-12 (residual): the explicit list above must be extended by
    # hand for every new file, and it was already missed twice
    # (digest_queue.json, binding_confirmations.json). Sweep every
    # *.json in the dir, plus any leftover *.tmp, so a future file
    # is caught even if nobody remembered to list it here.
    _listed = {"session.json.enc", "session.json", "contacts.json",
               "quote_cache.json", "owner.json", "send_ledger.json",
               "approval_requests.json", "rate_limit.json",
               "digest_queue.json", "binding_confirmations.json",
               "version_notify.json", "unknown_senders.json",
               "subscribe_ask.json", "update_offer.json",
               "todo_today.txt", "chatlog.md", "corrections.md",
               "send_audit.jsonl"}
    for p in base.glob("*.json"):
        if p.name not in _listed and (p.stat().st_mode & 0o777) & 0o077:
            problems.append(f"{p.name} mode is {oct(p.stat().st_mode & 0o777)}, expected 0600 (unlisted data file)")
    # A-07: *.jsonl files escape the *.json sweep above; send_audit.jsonl
    # is in the explicit list, this catches any future .jsonl file.
    for p in base.glob("*.jsonl"):
        if p.name not in _listed and (p.stat().st_mode & 0o777) & 0o077:
            problems.append(f"{p.name} mode is {oct(p.stat().st_mode & 0o777)}, expected 0600 (unlisted data file)")
    for p in base.glob("*.tmp*"):
        problems.append(f"leftover temp file {p.name} in data dir; remove it (may hold a stale copy)")
    media = base / "media"
    if media.exists() and (media.stat().st_mode & 0o777) & 0o077:
        problems.append(f"media/ mode is {oct(media.stat().st_mode & 0o777)}, expected 0700")
    # A-07: the media dir mode was checked but the files inside were
    # not; upstream downloads chmod 0600, but anything copied in by
    # hand (or by another tool) keeps its own mode. Report the first 5.
    if media.exists():
        try:
            _bad_media = [p for p in media.iterdir()
                          if p.is_file() and (p.stat().st_mode & 0o777) & 0o077][:5]
        except OSError:
            _bad_media = []
        for p in _bad_media:
            problems.append(f"media/{p.name} mode is {oct(p.stat().st_mode & 0o777)}, expected 0600")
    return problems


def secure_delete_plaintext_session(data_dir: str) -> bool:
    """Overwrite then delete plain session.json. Returns True if deleted.

    Returns False if there was no plain file. This is best-effort:
    on SSDs, overwriting does not guarantee the old bytes are gone.
    """
    p = Path(data_dir) / "session.json"
    if not p.exists():
        return False
    # A-06: never overwrite through a symlink: open("r+b") would zero
    # the link TARGET (e.g. an attacker's link to ~/.ssh/id_rsa).
    # Refuse and let the operator remove the link by hand.
    if p.is_symlink():
        return False
    try:
        size = p.stat().st_size
        with open(p, "r+b") as f:
            f.write(b"\x00" * size)
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    try:
        p.unlink()
    except OSError:
        return False
    return True
