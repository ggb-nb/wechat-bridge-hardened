#!/usr/bin/env python3
"""Apply hardening patches to a copy of wechat-ilink-muse-bridge ilink.py v1.3.2.

Usage:
    python3 apply_hardening.py /path/to/ilink.py

- Text-only patching: reads the file, applies string replacements, writes back.
- Never runs the bridge, never logs in, never touches the network.
- Fail-closed (fixed in 5-round review, R5-01/M01/V14):
  * Input is checked first: file must be named ilink.py, contain
    VERSION = "1.3.2" and no "hardened" marker, else refuse.
  * Backup is created once, never overwritten: if
    ilink.py.bak-hardened already exists with different content, refuse.
    The backup is made only after all patches succeed in memory
    (E-03), so a failed run leaves no backup behind for rollback
    to pick up. After writing, the file is re-read and verified
    (E-07); on verification failure the backup is restored.
  * NO file is written if any patch SKIPPED. The version bump is
    applied only after all other patches succeeded.
  * Write is atomic: temp file in same dir + os.replace.
- Prints PATCHED / SKIPPED for every patch. Any SKIPPED means:
  stop, do not install, original file is untouched.
- Version (fixed F1-01, supersedes R5-03/M03/B36): VERSION becomes
  "1.3.2.1" — _parse_version takes only the first 3 segments, so it
  compares as (1,3,2) and upstream 1.3.3 updates are still seen.
  Plain "1.3.3" would collide with upstream's next release and
  permanently block updates. Hardened identity is a separate constant
  HARDENED_BUILD = "hardened".
- See AUDIT.md for evidence for every patch.
"""
import hashlib
import os
import sys
import shutil
import threading
import time
from pathlib import Path

PATCHES = [
    ("P1-hash-required",
     'print(f"WARNING: no ilink.py sha256 in release notes for "\n              f"{head}; installing without hash check",\n              file=sys.stderr, flush=True)',
     'print(f"UPDATE_FAILED:verify:hash_missing", file=sys.stderr, flush=True)\n        return 1'),
    ("P2-redirect-allowlist",
     'if redirect.startswith("http"):\n            req = urllib.request.Request(redirect, method="GET")',
     'if redirect.startswith("http"):\n            from urllib.parse import urlparse as _up2\n            import re as _re2\n            _h2 = (_up2(redirect).hostname or "").lower()\n            if _h2 != "ilinkai.weixin.qq.com" and not _re2.fullmatch(r"idc-\\d+\\.weixin\\.qq\\.com", _h2):\n                return {}\n            req = urllib.request.Request(redirect, method="GET")'),
    ("P3b-data-dir-mode",
     "os.makedirs(BRIDGE, exist_ok=True)\nos.makedirs(os.path.join(BRIDGE, \"media\"), exist_ok=True)",
     "os.makedirs(BRIDGE, exist_ok=True)\nos.makedirs(os.path.join(BRIDGE, \"media\"), exist_ok=True)\ntry:\n    os.chmod(BRIDGE, 0o700)\n    os.chmod(os.path.join(BRIDGE, \"media\"), 0o700)\nexcept OSError as _e:\n    print(f\"WARNING: chmod data/media failed: {_e}\", file=sys.stderr, flush=True)"),
    ("P3b-qr-file-mode",
     '        with open(path, "wb") as f:\n            f.write(base64.b64decode(b64))',
     '        with open(path, "wb") as f:\n            f.write(base64.b64decode(b64))\n        os.chmod(path, 0o600)  # hardened: QR image is a login credential'),
    ("P4-bind-5min",
     "BIND_DEFAULT_SECONDS = 600",
     "BIND_DEFAULT_SECONDS = 300  # hardened: 5-minute binding window"),
    ("P5-media-ext-whitelist",
     '    if item_type == 4:\n        fname = sub.get("file_name") or ""\n        if "." in fname:\n            ext = fname.rsplit(".", 1)[-1][:8]',
     '    if item_type == 4:\n        fname = sub.get("file_name") or ""\n        _ext = fname.rsplit(".", 1)[-1].lower()[:8] if "." in fname else ""\n        ext = _ext if _ext in {"jpg", "jpeg", "png", "gif", "webp", "mp4", "mov", "mp3", "silk", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "zip"} and _ext.isalnum() else "bin"  # hardened: whitelist only, no "/" or ".."'),
    ("P6-media-url-allowlist",
     "    if full_url:\n        url = full_url",
     '    if full_url:\n        from urllib.parse import urlparse as _up\n        if (_up(full_url).hostname or "").lower() not in {"novac2c.cdn.weixin.qq.com", "ilinkai.weixin.qq.com"}:\n            print("MEDIA_ERROR:full_url host not allowed", file=sys.stderr, flush=True)\n            return None\n        url = full_url'),
    ("P7-verify-code-encode",
     '                url += f"&verify_code={verify_code}"',
     '                from urllib.parse import quote as _q\n                url += f"&verify_code={_q(verify_code, safe=\'\')}"'),
    ("P8-api-response-cap",
     "    with urllib.request.urlopen(req, timeout=timeout) as r:\n        return json.loads(r.read().decode())",
     "    with urllib.request.urlopen(req, timeout=timeout) as r:\n        _raw = r.read(10 * 1024 * 1024 + 1)\n        if len(_raw) > 10 * 1024 * 1024:\n            raise ValueError(\"api response too large\")\n        return json.loads(_raw.decode())"),
    ("P10-quote-ttl",
     "QUOTE_CACHE_TTL = 30 * 86400",
     "QUOTE_CACHE_TTL = 7 * 86400  # hardened: 7 days, was 30"),
    ("P10-quote-cap",
     "QUOTE_CACHE_CAP = 10000",
     "QUOTE_CACHE_CAP = 2000  # hardened: was 10000"),
    ("P11-seen-cap",
     "SEEN_CAP = 500",
     "SEEN_CAP = 5000  # hardened: was 500, fewer duplicate replies on replay"),
    ("P12-health-redact",
     'lines.append(f"poll: last error {tail[-1][:90]}")',
     'lines.append("poll: last error (see poll.log)")  # hardened: do not print message text in health output'),
    ("P13-http-status-check",
     "    with urllib.request.urlopen(req, timeout=timeout) as r:\n        status = r.status",
     "    with urllib.request.urlopen(req, timeout=timeout) as r:\n        status = r.status\n        if status not in (200, 206):\n            return status, b\"\", None, False  # hardened: do not treat an error body as media"),
    # --- New in 5-round review ---
    ("P14-filekey-secrets",
     'filekey = "%032x" % random.getrandbits(128)',
     'filekey = secrets.token_hex(16)  # hardened: was predictable random.getrandbits'),
    ("P15-qrcode-encode",
     'url = f"ilink/bot/get_qrcode_status?qrcode={qrcode}"',
     'from urllib.parse import quote as _q2\n            url = f"ilink/bot/get_qrcode_status?qrcode={_q2(qrcode, safe=\'\')}"'),
    ("P16-media-prune-7d",
     "MEDIA_PRUNE_MAX_AGE_DAYS = 30",
     "MEDIA_PRUNE_MAX_AGE_DAYS = 7  # hardened: align with quote cache TTL, was 30"),
    ("P17-bind-cap",
     "wait_secs = max(0, int(wait_secs))",
     "wait_secs = max(0, min(300, int(wait_secs)))  # hardened: bind/login window capped at 300s"),
    # --- New in A-group final review (2026-12-07) ---
    # A-01: the tag check only refused "/" and "..". A tag is spliced into
    # raw.githubusercontent URLs, the compare-API URL and ".bak-<tag>"
    # filenames, so "?", "#", "%", "@" and "%2e%2e" (no literal "..")
    # could pollute the URL query string or create odd backup names.
    # Allowlist the charset: letters, digits, dot, underscore, hyphen.
    ("P18-update-tag-allowlist",
     'if not tag or "/" in tag or ".." in tag:',
     'if not tag or "/" in tag or ".." in tag or not re.fullmatch(r"[A-Za-z0-9._-]+", tag) or not re.search(r"[A-Za-z0-9]", tag):  # hardened: tag charset allowlist (A-01) + at least one alnum, so "." alone is rejected (X-23)'),
    # --- P20-P22: added 2026-12-07 to close the verify gap ---
    # verify_hardening.py already required P1-P22, but apply_hardening.py
    # only patched up to P18, so a freshly patched file failed its own
    # self-check (VERIFY_FAILED). These three close that gap. Anchors
    # were verified against v1.3.2 raw text, each occurring exactly once.
    # P20: urllib follows 301/302/307 by default and would resend the
    # Bearer token to another host (R5-06). The guard is installed at
    # import time via install_opener, so it covers api() AND every
    # other urlopen() call in the process (version check, media
    # download, login redirect follow). Same-host redirects still pass.
    ("P20-no-cross-host-redirect",
     'BASE_URL = "https://ilinkai.weixin.qq.com"',
     'BASE_URL = "https://ilinkai.weixin.qq.com"\n\n\nclass _NoCrossHostRedirect(urllib.request.HTTPRedirectHandler):  # hardened: P20\n    """Refuse cross-host redirects: urllib follows 301/302/307 by\n    default and would resend the Bearer token to another host."""\n    def redirect_request(self, req, fp, code, msg, headers, newurl):\n        from urllib.parse import urlparse as _up20\n        _orig = (_up20(req.full_url).hostname or "").lower()\n        _new = (_up20(newurl).hostname or "").lower()\n        if _new and _new != _orig:\n            raise urllib.error.HTTPError(newurl, code, "hardened: cross-host redirect refused", headers, fp)\n        return urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)\n\n\nurllib.request.install_opener(urllib.request.build_opener(_NoCrossHostRedirect))  # hardened: P20, applies to all urlopen() calls in this process'),
    # P21: send ledger entries expired after 1 day, so a retry with the
    # same --key after 24h got a fresh client_id and could double-send
    # (B02). 7 days matches the quote-cache / media retention window.
    ("P21-ledger-ttl-7d",
     "SEND_LEDGER_TTL = 86400  # ledger entries older than this are pruned on write",
     "SEND_LEDGER_TTL = 7 * 86400  # hardened: 7 days, was 1 day (P21)"),
    # P22: version notifications pushed the first 800 chars of the
    # release notes verbatim to WeChat (A-12: social-engineering
    # vector). Push only the link; the owner reads the notes on GitHub.
    ("P22-no-release-notes-excerpt",
     '    excerpt = body[:800]\n    if len(body) > 800:\n        excerpt += "……"\n    lines = [f"微信桥有新版了：{tag}（当前 {VERSION}）。"]\n    if excerpt:\n        lines.append(f"【更新内容】{excerpt}")\n    else:\n        lines.append("【更新内容】（本次无更新说明）")',
     '    excerpt = ""  # hardened\n    lines = [f"微信桥有新版了：{tag}（当前 {VERSION}）。"]\n    lines.append("【更新内容】请到详情链接查看，发布说明原文不直接推送")'),
    # NOTE (R5, B30/V15): rollback picks the newest ilink.py.bak-*
    # by mtime, so it can pick ilink.py.bak-hardened (the pre-patch
    # 1.3.2 copy) and silently wipe hardening. No reliable patch
    # string exists in v1.3.2 for _newest_backup, so this is NOT
    # auto-patched: instead, store the backup OUTSIDE the bridge
    # dir after patching (see README rollback section), and never
    # run upstream `rollback` without checking VERSION first.
]

PATCHES_ALL = [
    ("P9-secrets-client-id",
     "random.randint(0, 0xFFFFFFFF)",
     "secrets.randbits(32)"),
    ("P9-secrets-media-name",
     "random.randint(0, 0xFFFFFF)",
     "secrets.randbits(24)"),
]


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    if len(sys.argv) != 2:
        print("usage: python3 apply_hardening.py /path/to/ilink.py")
        return 2
    path = Path(sys.argv[1])
    if not path.is_file() or path.name != "ilink.py":
        print(f"refusing: expected a file named ilink.py, got {path}")
        return 1
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        print("refusing: input is not valid UTF-8")
        return 1
    print(f"input sha256: {_sha256(path)}")
    if 'VERSION = "1.3.2"' not in text:
        print("refusing: input is not v1.3.2 (VERSION line not found)")
        print(f"input sha256: {_sha256(path)} (record this hash with the file you tried to patch)")
        return 1
    if "hardened" in text:
        print("refusing: input already looks hardened")
        print(f"input sha256: {_sha256(path)} (to re-patch, restore the 1.3.2 backup first; see WIRING.md)")
        return 1
    # E-03: the backup is created ONLY after every patch has
    # succeeded in memory (see below). A failed run must leave no
    # side effects: no backup file for rollback to pick up, no write.
    failed = []
    for name, old, new in PATCHES:
        # E-01: require exactly one occurrence. replace(..., 1) used
        # to silently patch only the first copy if a pattern appeared
        # twice, then report PATCHED and bump the version.
        n = text.count(old)
        if n == 1:
            text = text.replace(old, new, 1)
            print(f"PATCHED: {name}")
        elif n == 0:
            print(f"SKIPPED: {name} pattern not found - STOP, do not install")
            failed.append(name)
        else:
            print(f"SKIPPED: {name} pattern occurs {n} times (expected 1) - STOP, do not install")
            failed.append(name + "-ambiguous")
    for name, old, new in PATCHES_ALL:
        n = text.count(old)
        if n:
            text = text.replace(old, new)
            print(f"PATCHED: {name} ({n} occurrence(s))")
            if "import secrets" not in text:
                if "import random\n" in text:
                    text = text.replace("import random\n", "import random\nimport secrets  # hardened: CSPRNG for ids\n", 1)
                else:
                    print("FAILED: P9 could not insert 'import secrets' - STOP")
                    failed.append(name + "-import")
        else:
            print(f"SKIPPED: {name} pattern not found - STOP, do not install")
            failed.append(name)
    if "import secrets" not in text or "secrets.randbits" not in text:
        print("FAILED: P9 verification failed - 'import secrets' missing after patch")
        failed.append("P9-verify")
    # Version bump LAST, only if everything else succeeded (R5-01).
    # E-09: record which patch set was applied, so a later auditor
    # can tell P1-P13-only files from P1-P22 files without guessing.
    # E-05: the bump is labelled PV-, not P1-: P1 is already the
    # hash-required patch, reusing its name hid which step ran.
    if not failed:
        if 'VERSION = "1.3.2"' in text:
            text = text.replace('VERSION = "1.3.2"', 'VERSION = "1.3.2.1"\nHARDENED_BUILD = "hardened"  # hardened fork marker; 1.3.2.1 parses as (1,3,2) so upstream 1.3.3 updates are still seen (F1-01)\nHARDENED_PATCHES = "P1-P22"  # patch set applied; see CHANGELOG.md', 1)
            print("PATCHED: PV-version-bump (1.3.2 -> 1.3.2.1 + HARDENED_BUILD + HARDENED_PATCHES)")
        else:
            print("FAILED: version line disappeared during patching")
            failed.append("PV-version-bump")
    if failed:
        print(f"FAILED patches: {', '.join(failed)} - original file NOT written, no backup created")
        return 1
    backup = path.with_name("ilink.py.bak-hardened")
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
    tmp = path.with_name(f"ilink.py.tmp-hardened-{os.getpid()}-{threading.get_ident()}-{int(time.time()*1000)}")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.chmod(tmp, orig_mode)  # B7-02: keep the original mode (e.g. +x), os.replace would otherwise reset it to 0644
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
    # E-07: post-write verification: re-read what is actually on
    # disk and check the new strings are there. If verification
    # fails, restore the backup instead of leaving a bad file.
    written = path.read_text(encoding="utf-8")
    _missing = [s for s in ('VERSION = "1.3.2.1"', 'HARDENED_BUILD = "hardened"',
                            'HARDENED_PATCHES = "P1-P22"', "import secrets",
                            "secrets.randbits")
                if s not in written]
    if _missing:
        print(f"FAILED: post-write verification failed, missing: {', '.join(_missing)} - restoring backup")
        shutil.copy2(backup, path)
        return 1
    print("MANUAL: P3 session encryption - use session_crypto.py, delete plain session.json by hand")
    print("MANUAL: P1b hook scripts in update-to have no hash check - review them by hand before any update")
    print("MANUAL: P4 second confirmation - enforced by access_control.py + AGENTS-hardened.md, not by ilink.py")
    print("MANUAL: after any upstream update-to, re-run this script; update-to replaces ilink.py and wipes hardening")
    print("OK: all auto patches applied, file written atomically and verified. Verify with: python3 -m py_compile ilink.py")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
