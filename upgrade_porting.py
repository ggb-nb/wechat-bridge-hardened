#!/usr/bin/env python3
"""Upgrade porting check for the hardened WeChat bridge (F5-01).

Problem: after upstream `update-to`, ilink.py is replaced by a NEW
upstream version. apply_hardening.py refuses it (its VERSION gate
only accepts 1.3.2), so the operator must port P1-P22 to the new
version by hand. There is no safe way to auto-apply old patches to
new code: an anchor that moved, changed, or vanished would either
be skipped (leaving a hole) or applied in the wrong place (breaking
the bridge). This script is the porting workbench -- it does NOT
patch anything:

    python3 upgrade_porting.py /path/to/new-ilink.py

For every patch P1-P22 it reports, against the NEW file:
- APPLIES: anchor occurs exactly once -- the patch can be carried
  over as-is (still verify by running apply_hardening.py on a copy
  afterwards; this script never writes).
- MISSING: anchor occurs 0 times -- the upstream code moved or
  changed; port by hand, following UPGRADE.md, and do NOT ship the
  bridge until the patch has an equivalent in the new version or
  the change is documented as obsolete.
- AMBIGUOUS: anchor occurs 2+ times -- do not guess which copy to
  patch; read the new code and pick the right site by hand.

Exit 0 only when every patch APPLIES. Anything else exits 1 with
the per-patch report. The report is also the checklist for
UPGRADE.md: each patch has a one-line "what to check in the new
version" note in PORTING_NOTES below.

This file never imports or runs the bridge.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import apply_hardening as ah

PORTING_NOTES = {
    "P1-hash-required": "Check cmd_update_to still warns-and-installs without a hash; if upstream now requires a hash, this patch is obsolete -- record that in CHANGELOG.md.",
    "P2-redirect-allowlist": "Check _follow_login_redirect still follows absolute URLs; if upstream added its own allowlist, compare the host lists.",
    "P3b-data-dir-mode": "Check BRIDGE makedirs + QR image write still use default modes.",
    "P4-bind-5min": "Check BIND_DEFAULT_SECONDS is still 600 in the new version.",
    "P5-media-ext-whitelist": "Check download_media_item still takes the extension from the sender's filename.",
    "P6-media-url-allowlist": "Check download_media_item still trusts full_url unchecked.",
    "P7-verify-code-encode": "Check cmd_login still splices verify_code into a URL unencoded.",
    "P8-api-response-cap": "Check api() still does an unbounded r.read().",
    "P10-quote-ttl": "Check QUOTE_CACHE_TTL / QUOTE_CACHE_CAP values.",
    "P11-seen-cap": "Check SEEN_CAP value.",
    "P12-health-redact": "Check cmd_health still prints the poll.log tail.",
    "P13-http-status-check": "Check _http_get_range still ignores the HTTP status.",
    "P14-filekey-secrets": "Check filekey still uses random.getrandbits.",
    "P15-qrcode-encode": "Check get_qrcode_status URL still splices qrcode unencoded.",
    "P16-media-prune-7d": "Check MEDIA_PRUNE_MAX_AGE_DAYS value.",
    "P17-bind-cap": "Check the wait_secs line is still only in cmd_bind (F5-03: login is NOT capped).",
    "P18-update-tag-allowlist": "Check cmd_update_to tag validation is still only '/' and '..'.",
    "P20-no-cross-host-redirect": "Check BASE_URL anchor still exists and api() still uses urllib.request.urlopen (which follows cross-host redirects); P20 installs a _NoCrossHostRedirect opener at import time, so it covers all urlopen() calls.",
    "P21-ledger-ttl-7d": "Check SEND_LEDGER_TTL value.",
    "P22-no-release-notes-excerpt": "Check _update_notify_text still pushes the release-notes excerpt to WeChat.",
}


def check_portability(new_path: str):
    """Return (all_apply, report) where report is a list of dicts
    with keys: patch, status (APPLIES/MISSING/AMBIGUOUS), count, note."""
    text = Path(new_path).read_text(encoding="utf-8")
    report = []
    for name, old, _new in ah.PATCHES:
        n = text.count(old)
        status = "APPLIES" if n == 1 else ("MISSING" if n == 0 else "AMBIGUOUS")
        report.append({"patch": name, "status": status, "count": n,
                       "note": PORTING_NOTES.get(name, "")})
    for name, old, _new in ah.PATCHES_ALL:
        n = text.count(old)
        # PATCHES_ALL are global replacements: any count >= 1 applies,
        # but the count must be checked against the expected counts
        # (E-16) before shipping.
        status = "APPLIES" if n >= 1 else "MISSING"
        report.append({"patch": name, "status": status, "count": n,
                       "note": f"global replacement; expected counts are in apply_hardening.EXPECTED_PATCH_COUNTS -- verify {n} matches before shipping."})
    all_apply = all(r["status"] == "APPLIES" for r in report)
    return all_apply, report


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        print("usage: python3 upgrade_porting.py /path/to/new-ilink.py")
        return 2
    path = Path(argv[0])
    if not path.is_file():
        print(f"not found: {path}")
        return 1
    try:
        all_apply, report = check_portability(str(path))
    except UnicodeDecodeError:
        print("refusing: input is not valid UTF-8")
        return 1
    for r in report:
        print(f"{r['status']:10s} {r['patch']:28s} occurrences={r['count']}  {r['note']}")
    if all_apply:
        print("PORTING_OK: every patch anchor applies as-is to this version. "
              "Still run apply_hardening.py on a COPY and read its PATCHED/SKIPPED output -- this check is necessary, not sufficient.")
        return 0
    print("PORTING_INCOMPLETE: some patches need manual porting. Do NOT ship "
          "this version unpatched; follow UPGRADE.md per patch.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
