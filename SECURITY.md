# Security Policy

## What this project is — and is not

This is a hardened fork of the community project
`gfydfhcf/wechat-ilink-muse-bridge` (v1.3.2, MIT). It is **not**
an official Tencent / WeChat / Muse product, and it is **not
100% safe** — see AUDIT.md (290 items found; ~30 remain
unrepaired, each with its reason and mitigation). Read AUDIT.md
and WIRING.md before installing or running anything.

This code handles a WeChat login session. A leaked `session.json`
or `ILINK_SESSION_KEY` is a leaked WeChat login: keep both out of
git, out of chat logs, and out of screenshots. Session files are
gitignored (`data/`, `session.json*`, `*.enc`, `*.key`).

## Reporting a vulnerability

Please open a GitHub issue titled `[security] …` describing the
issue, the affected file and version, and steps to reproduce if
you have them. **Do not include any real session token, QR code,
phone number, WeChat ID, or other personal data** in the report —
use placeholders.

There is no paid bug bounty. Reports are handled on a best-effort
basis; confirmed issues are fixed and noted in CHANGELOG.md.
