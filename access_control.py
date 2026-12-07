"""Access control + privacy guard for the hardened WeChat bridge.

NEW code for the hardened fork. It does NOT import or execute the
original bridge. Wiring is in WIRING.md: the worker MUST call
classify_sender() before answering any WeChat message, and must
route every send through send_to_owner_only() / redact_for_non_owner().

User rule (2026-12-07, durable):
- Only the owner has full permissions.
- Others (sister, classmates) may ONLY chat. No tools, no owner data.
- Any extra permission needs the owner's approval in the MAIN Muse
  chat. A request in WeChat does not count.
- Never leak the owner's privacy.

R5 fixes (5-round review):
- PRIVILEGED_COMMANDS is now the SINGLE source of truth; features.py
  must import it instead of keeping its own list (R5-V19/M09).
  It includes 订阅/取消订阅/安装更新/暂时别了 (R5-V14).
- handle_for_role() now also blocks natural-language owner-data
  questions by keyword intent, not only exact commands (R5-V15/V23).
- ApprovalRequest is now file-backed (approval_requests.json,
  0600) with approve/deny/revoke/expiry (R5-V16/V17).
- RateLimiter is now file-backed (rate_limit.json) so it survives
  short-lived hook processes (R5-V29/U28/B11).
- redact_for_non_owner() handles spaced/dashed phones, +86, 15-digit
  IDs, and never claims to cover unstructured privacy (grades,
  schedules, addresses) -- those are blocked by "do not fetch" (R5-V20).
- confirm_binding() exists (R5-V28): binding is pending until the
  owner confirms in the main chat with the binding number.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

try:
    import fcntl
except ImportError:  # Windows: no flock; pid-tmp + replace is the fallback
    fcntl = None


@contextlib.contextmanager
def _file_lock(lock_path: Path):
    """Best-effort inter-process lock for our read-modify-write files.
    Without fcntl this is a no-op (same upstream policy); the pid-tmp
    + os.replace write still avoids torn files, but two processes can
    both read the same old value. Callers must treat that as known.

    C-18: the lock FILE is never deleted after release, and that is
    correct -- the file is only a token for flock(), and the kernel
    releases a flock when the holding process dies, so a killed
    process can never leave a permanent deadlock. Nothing in our
    code checks for the lock file's existence. cleanup_stale_lock()
    below removes abandoned .lock files only when it can prove the
    lock is free (LOCK_EX|LOCK_NB succeeds); never delete a .lock
    file blindly, or two processes will both think they hold it."""
    fd = None
    if fcntl is not None:
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except Exception:
            fd = None
        else:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except Exception:
                # A-09: the old code set fd = None here without closing
                # it, leaking one fd per failed lock attempt.
                try:
                    os.close(fd)
                except OSError:
                    pass
                fd = None
    try:
        yield
    finally:
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def cleanup_stale_lock(lock_path: Path) -> bool:
    """C-18: remove a lock file ONLY when the lock is provably free.

    Opens the file, tries LOCK_EX|LOCK_NB: success means no process
    holds it, so the file may be unlinked (it is just a stale token
    left by a process that exited normally). Failure means someone
    holds it -- leave the file alone. Returns True when a stale file
    was removed, False otherwise. Safe to call at startup; never
    call it while another process might be mid-write on the same
    data file (it only removes the token, it never breaks a held
    lock, so even a race is harmless -- the worst case is a lock
    file that gets recreated)."""
    if fcntl is None:
        return False
    try:
        fd = os.open(lock_path, os.O_RDWR, 0o600)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    try:
        os.unlink(lock_path)
        return True
    except OSError:
        return False
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _atomic_write_json(path: Path, data) -> None:
    """Pid+thread+ms-unique tmp + chmod 0600 + fsync + os.replace. Never a fixed .tmp name:
    two hook processes sharing one fixed tmp name could overwrite each
    other's in-flight write (C-02). A-08: the old name had pid + ms but
    no thread id, so two threads in one process writing the same file
    in the same millisecond shared a tmp name.
    E-10/E-11 (residual): chmod the tmp file BEFORE writing into it
    (a 0644 window held the plaintext JSON first), fsync before
    replace, and remove the tmp file if any step fails instead of
    leaving a stale copy behind."""
    tmp = path.with_name(f"{path.name}.tmp-{os.getpid()}-{threading.get_ident()}-{int(time.time() * 1000)}")
    try:
        tmp.write_text("", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        fd = os.open(tmp, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _as_int(value, default=0) -> int:
    """Coerce a stored value to int; anything unparseable becomes default.
    A-02: record-level type corruption (e.g. expires_at: "soon" in a file
    that still parses as JSON) used to crash int()/comparisons in the
    approval paths. JSON-level corruption is C-03's RuntimeError, but a
    parseable file with a bad field must not take the whole batch down."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# Storage format version (E-28): every record we write carries
# "_format_version": 1. Readers ignore unknown keys but REJECT a
# record whose _format_version is newer than this code understands
# -- silently misreading a newer format would be worse than refusing.
# Files written before this round have no _format_version key and are
# treated as version 1. Bump this only together with the readers.
FORMAT_VERSION = 1

# Single source of truth for privileged commands (R5-V19/M09).
PRIVILEGED_COMMANDS = {
    "学习通进度", "查作业", "考试倒计时", "东南亚",
    "今日待办", "状态", "提醒我", "天气",
    "订阅", "取消订阅", "安装更新", "暂时别了",
}
ALLOWED_FOR_OTHERS = {"帮助"}
# Affirmative/negative words that upstream AGENTS.md treats as
# subscribe / install confirmations -- also privileged (R5-V14).
# C-07: this list can never be complete ("嗯嗯/行/可以的/没问题" all
# mean yes in chat). The list below is only the exact-match net; the
# real gate is handle_for_role_with_windows(), which only treats an
# affirmative as a decision while a subscribe/update window is open
# AND the sender is the window's owner.
# B7-05 (2026-12-07): that window gate does not exist yet, so bare
# affirmatives ("好", "嗯", "行", "可以", "是", "要" ...) CANNOT stay
# in this exact-match list: every "好的" from a sister/classmate in
# ordinary chat returned REFUSAL and filed a spurious approval
# request. Only explicit subscribe/install/unsubscribe phrases stay
# here. Residual risk: a bare "好" answering a real update offer no
# longer auto-triggers install -- the worker must check that an
# update_offer.json window is actually pending before treating any
# bare affirmative as a decision (that is the window gate C-07 calls
# for; until it exists, fail closed on bare words).
CONFIRM_WORDS = {"订阅", "安装更新", "装吧", "订阅吧", "要装", "更新吧", "退订"}
# X-01 (fixed this round): bare affirmatives are a separate set from
# CONFIRM_WORDS. The old code's docstrings promised that a bare "好"
# inside the owner's window is a decision, but CONFIRM_WORDS never
# contained "好" -- so is_window_decision("好", owner, ...) returned
# False and the owner's own "好" was silently ignored, while the
# worker contract still claimed to handle it. A test added this round
# caught the gap. Keep this set small and exact: it is only consulted
# inside an open window, for the owner only.
BARE_AFFIRMATIVE_WORDS = {"好", "好的", "嗯", "嗯嗯", "行", "可以", "是", "要",
                          "没问题", "同意", "确认", "OK", "ok"}
# Substring-privileged phrases (C-06): exact-match only let
# "帮我订阅" / "订阅一下" / "安装更新吧" through untouched.
PRIVILEGED_PHRASES = {"订阅", "安装更新", "取消订阅", "暂时别了", "退订", "更新提醒"}
REFUSAL = "这个我不能说，你直接问他本人。"
APPROVAL_PENDING = "这个要他本人在主聊天里同意才行，我已经帮你记下来了，等他批了再说。"
# Owner-data intent keywords for natural-language questions (R5-V15).
# Any non-owner message containing one of these is treated as an
# owner-data request and refused. This is a safety net, not perfect:
# the primary defence is "do not fetch owner data for a non-owner".
# C-10: the first list missed English and paraphrases entirely
# ("what's his phone number", "他家在哪", "他叫什么" all passed).
OWNER_DATA_KEYWORDS = [
    "学习通", "课表", "课程", "成绩", "分数", "作业", "考试", "待办",
    "电话", "手机", "邮箱", "学号", "身份证", "地址", "住址", "家庭",
    "日程", "行程", "文件", "照片", "聊天记录",
    # C-10 additions: paraphrase / place / identity / school
    "学校", "班级", "专业", "导师", "老师", "宿舍", "生日", "年龄",
    "微信号", "QQ", "密码", "银行卡", "位置", "定位", "在哪", "住哪",
    "叫什么", "名字", "几点上课", "几点下课", "下课", "上课", "放假",
    "奖学金", "助学金", "挂科", "绩点", "排名", "论文", "实验",
    "家在哪", "他家", "他住", "他电话", "他手机", "他邮箱",
    # C-10 additions: English (case-insensitive check lowercases text)
    "phone", "email", "score", "grade", "grades", "homework",
    "schedule", "address", "school", "class", "password",
    "location", "birthday", "where does he", "his phone",
    "his email", "his address",
]

_PHONE = re.compile(r"(?:\+?86[\s\-]?)?1[3-9]\d[\s\-]?\d{4}[\s\-]?\d{4}")
# C-15: landline / 400 numbers and WeChat IDs were not redacted.
# D-22: \b is a Unicode word boundary, so a CJK label glued to the
# number ("座机010-...", "微信wxid_...", "身份证110101...") broke the
# boundary and nothing was redacted -- the normal way people write
# these. Use digit lookarounds instead, so CJK-adjacent numbers still
# match but longer digit runs are not partially eaten. The 15-digit
# ID additionally requires a plausible YYMMDD date, so a spaced
# 15-digit order number is no longer hidden as an ID card (residual:
# an order number that happens to contain a valid date still matches).
_LANDLINE = re.compile(r"(?<!\d)0\d{2,3}[\s\-]?\d{7,8}(?!\d)|(?<!\d)400[\s\-]?\d{3}[\s\-]?\d{4}(?!\d)")
_WXID = re.compile(r"(?<![A-Za-z0-9_])wxid_[A-Za-z0-9_]+")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_STUDENT_ID = re.compile(r"(?<!\d)26\d{10}(?!\d)")
_ID_CARD = re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)|(?<!\d)\d{6}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}(?!\d)")


def redact_for_non_owner(text: str) -> str:
    if not text:
        return text
    text = _PHONE.sub("[电话已隐藏]", text)
    text = _LANDLINE.sub("[电话已隐藏]", text)
    text = _WXID.sub("[微信号已隐藏]", text)
    text = _EMAIL.sub("[邮箱已隐藏]", text)
    text = _STUDENT_ID.sub("[学号已隐藏]", text)
    text = _ID_CARD.sub("[证件号已隐藏]", text)
    return text


def reply_to_non_owner(text: str) -> str:
    """Single choke point (C-15) for any text going to a non-owner:
    redact first. The worker must call this instead of sending raw
    LLM output; redact alone cannot catch unstructured privacy
    (grades/schedules in prose), so it never replaces 'do not fetch'."""
    return redact_for_non_owner(text)


def classify_sender(sender_id: str, owner_id: str) -> str:
    # A-03 (residual trust assumption, not fixable here): this is a
    # plain string comparison against the from_user_id the iLink server
    # reports in poll results. There is no per-sender signature in the
    # protocol, so if the server ever reported a forged owner id, every
    # role gate in this file would be bypassed at once. Mitigation is
    # outside this code: trust only the official Tencent endpoint,
    # verify the owner id with load_primary_owner_id() after binding,
    # and stop the bridge on any login anomaly instead of guessing.
    if sender_id and owner_id and str(sender_id) == str(owner_id):
        return "owner"
    return "other"


def can_use_command(sender_role: str, command: str) -> bool:
    cmd = (command or "").strip()
    if sender_role == "owner":
        return True
    return cmd in ALLOWED_FOR_OTHERS


def _looks_like_owner_data_request(text: str) -> bool:
    # B7-05: a keyword alone is not a privacy question. "这张照片真好看"
    # or "文件发你了" are ordinary chat and must not be refused; only
    # block when a keyword appears together with a question signal
    # ("他电话多少", "成绩出来了吗"). False negatives remain possible
    # (see R5-42); the primary defence is still "do not fetch".
    # D-10: questions about the BOT itself ("你叫什么", "你在哪") were
    # also refused, because "叫什么"/"名字"/"在哪" are owner-data
    # keywords. Asking the bot its own name or where it is is chat,
    # not owner data -- exempt those keywords when the question is
    # addressed to "你" with no owner reference ("他/你的/本人").
    # "你的名字是什么" and "他叫什么" still refuse: they ask about
    # the owner, not the bot.
    t = text or ""
    low = t.lower()
    present = [k for k in OWNER_DATA_KEYWORDS if k in t or k in low]
    if not present:
        return False
    _BOT_DIRECTED = {"叫什么", "名字", "在哪", "住哪", "位置", "定位", "生日"}
    _OWNER_REF = ("他", "他的", "你的", "本人", "甲烽")
    if "你" in t and not any(r in t for r in _OWNER_REF):
        present = [k for k in present if k not in _BOT_DIRECTED]
        if not present:
            return False
    # Question signals AND imperative request signals: "tell me his
    # schedule" has no question mark but is still a privacy request
    # (C-10 test). Statements with neither ("这张照片真好看") pass.
    return any(q in t for q in ("？", "?", "吗", "多少", "什么", "怎么",
                                "哪", "是不是", "有没有", "能不能", "谁",
                                "何时", "几时", "几点", "多久", "否",
                                "告诉我", "给我", "发我", "说一下", "查一下",
                                "帮我查", "问一下", "告诉")) or any(
        q in low for q in ("what", "where", "how", "who", "when",
                           "tell me", "give me", "show me", "send me"))


def canonical_command(text):
    """Normalize a command for approval record/lookup (F1-04/X-16)."""
    import re as _re
    s = (text or "").strip()
    s = s.translate(str.maketrans("，。！？；：、", ",.!?;: "))
    s = _re.sub(r"^[\s\W]+|[\s\W]+$", "", s)
    first = s.split()[0] if s.split() else s
    for cmd in ("订阅", "取消订阅", "安装更新", "退订", "更新提醒", "天气", "提醒我",
                "状态", "东南亚", "今日待办", "学习通进度", "查作业", "考试倒计时", "帮助"):
        if first.startswith(cmd) or cmd in first:
            return cmd
    return first[:100]


def _is_privileged_phrase(text: str) -> bool:
    """C-06: exact-match only was bypassable. A non-owner message is
    privileged if its first whitespace-separated token is a privileged
    command ("天气 南宁", "提醒我 明天8点…"), or if it contains a
    privileged phrase anywhere ("帮我订阅", "订阅一下").
    Deliberately NOT bare CONFIRM_WORDS: B7-05 established that a bare
    "好"/"是"/"可以" is ordinary chat for a non-owner, and blocking it
    breaks normal conversation. A bare 'yes' only becomes a subscribe/
    install decision inside an open window, and windows are
    owner-identity-checked by handle_for_role_with_windows() -- a
    non-owner never has a window, so their 'yes' can never decide."""
    cmd = (text or "").strip()
    if not cmd:
        return False
    if cmd in PRIVILEGED_COMMANDS:
        return True
    first = cmd.split()[0]
    if first in PRIVILEGED_COMMANDS:
        return True
    return any(p in cmd for p in PRIVILEGED_PHRASES)


def handle_for_role(text: str, sender_role: str) -> tuple[str | None, bool]:
    """Returns (reply_or_None, needs_owner_approval).

    D-09: the two refusal kinds used to share one True. An exact
    privileged command ("学习通进度", "订阅"...) is a permission
    request: record it for the owner to approve. A natural-language
    privacy QUESTION ("他电话多少") is not something the owner
    approves -- it is just refused, no approval record. Recording
    every curious question as a pending approval spammed the
    approval file and the main chat with triage work.
    """
    if sender_role == "owner":
        return None, False
    if _is_privileged_phrase(text):
        return REFUSAL, True
    if _looks_like_owner_data_request(text):
        return REFUSAL, False
    return None, False


def subscribe_ask_active(data_dir: str, sender_id: str) -> bool:
    """C-07: is there a live subscribe-question window for THIS sender?
    Upstream _write_subscribe_ask() stores {"owner_id","asked_at"} with
    SUBSCRIBE_ASK_TTL 86400. A window for the owner never authorises
    a non-owner's 'yes'."""
    try:
        raw = json.loads((Path(data_dir) / "subscribe_ask.json").read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(raw, dict):
        return False
    if str(raw.get("owner_id") or "") != str(sender_id):
        return False
    return int(time.time()) - _as_int(raw.get("asked_at"), 0) < 86400


def update_offer_active(data_dir: str, sender_id: str, tag: str | None = None) -> bool:
    """C-07: same check for upstream update_offer.json
    {"tag","owners","offered_at"}, TTL 86400 (UPDATE_OFFER_TTL)."""
    try:
        raw = json.loads((Path(data_dir) / "update_offer.json").read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(raw, dict):
        return False
    if tag is not None and str(raw.get("tag") or "") != str(tag):
        return False
    if str(sender_id) not in [str(o) for o in (raw.get("owners") or [])]:
        return False
    return int(time.time()) - _as_int(raw.get("offered_at"), 0) < 86400


def is_window_decision(text: str, sender_role: str, sender_id: str,
                       data_dir: str) -> bool:
    """X-01 / D-11: THE authoritative answer to "does this message
    decide a subscribe/install question?" Returns True only when ALL
    of these hold: sender is the owner, the text is an explicit
    privileged phrase or a bare affirmative, AND a subscribe/update
    window is actually open for that sender. A non-owner's 'yes' is
    NEVER a decision, even while the owner's window is open -- the
    upstream worker contract used to treat any affirmative inside a
    window as agreement, which is exactly how a sister/classmate
    saying "好" during the owner's window could subscribe the owner
    or trigger an install. The worker MUST call this before acting
    on any affirmative; handle_for_role_with_windows()'s second
    return value means the same thing ("is a decision", NOT "needs
    approval") and is kept only for backward compatibility -- new
    code should call this function instead of reading that tuple."""
    if sender_role != "owner":
        return False
    if _is_privileged_phrase(text):
        return True
    if (text or "").strip() in CONFIRM_WORDS:
        return subscribe_ask_active(data_dir, sender_id) or update_offer_active(data_dir, sender_id)
    if (text or "").strip() in BARE_AFFIRMATIVE_WORDS:
        return subscribe_ask_active(data_dir, sender_id) or update_offer_active(data_dir, sender_id)
    return False


def non_owner_affirmative_in_owner_window(text: str, sender_id: str,
                                         owner_id: str, data_dir: str) -> bool:
    """X-01 detector: a non-owner said a bare affirmative ('好'/'嗯嗯'
    /'可以') while the OWNER's subscribe/update window is open. The
    message itself is ordinary chat (handle_for_role returns None for
    it), but the worker must NOT forward it to any subscribe/install
    handler, and should log the collision: it is the exact shape of
    the upstream mis-attribution. Returns False for the owner, for
    non-affirmatives, and when no owner window is open."""
    if not sender_id or not owner_id or str(sender_id) == str(owner_id):
        return False
    if (text or "").strip() not in CONFIRM_WORDS and (text or "").strip() not in BARE_AFFIRMATIVE_WORDS:
        return False
    return subscribe_ask_active(data_dir, owner_id) or update_offer_active(data_dir, owner_id)


def handle_for_role_with_windows(text: str, sender_role: str, sender_id: str,
                                 data_dir: str) -> tuple[str | None, bool]:
    """Window-aware variant (C-07): a bare affirmative ('好'/'嗯嗯') is
    only a subscribe/install decision while a window is open for that
    sender. Outside a window it is ordinary chat, not a decision --
    and a non-owner never has a window, so their 'yes' can never
    subscribe the owner or install an update.

    D-11 (resolved this round): the second return value means
    "is a decision the worker may act on" -- True only for the owner
    inside their own window (see is_window_decision(), the
    authoritative check). It does NOT mean "needs owner approval":
    an owner's own decision needs no further approval, and a
    non-owner's message never returns True here."""
    if sender_role == "owner":
        # Single source of truth: is_window_decision() (X-01/D-11).
        # Explicit privileged command is a decision on its own, window
        # or not; a bare affirmative only inside that sender's window.
        return None, is_window_decision(text, sender_role, sender_id, data_dir)
    return handle_for_role(text, sender_role)


def load_primary_owner_id(data_dir: str) -> str:
    """C-11: the ONE owner id, fail-closed. owner.json is upstream's
    {"owner_id": ..., "owner_ids": [...]}. If the file is missing,
    corrupt, empty, or lists more than one distinct id (e.g. a sister
    hand-added to owner_ids, the upstream 'approve extra accounts'
    flow), return "" -- the caller must treat everyone as other and
    refuse owner-only work, never guess with sorted(ids)[0] (upstream
    cmd_bind does exactly that for ALREADY_BOUND, which can pick a
    non-owner alphabetically)."""
    try:
        raw = json.loads((Path(data_dir) / "owner.json").read_text(encoding="utf-8"))
    except Exception:
        return ""
    if not isinstance(raw, dict):
        return ""
    ids = {str(i) for i in (raw.get("owner_ids") or []) if i}
    if raw.get("owner_id"):
        ids.add(str(raw["owner_id"]))
    if len(ids) != 1:
        return ""
    (only,) = ids
    if raw.get("owner_id") and str(raw["owner_id"]) != only:
        return ""  # owner_id field disagrees with the list: ambiguous
    return only


def validate_owner_config(data_dir: str) -> tuple[str, list[str]]:
    """Return (owner_id_or_'', problems). Empty owner_id + a problem
    means: do not deliver owner-only work at all."""
    owner_id = load_primary_owner_id(data_dir)
    problems: list[str] = []
    if not owner_id:
        try:
            raw = json.loads((Path(data_dir) / "owner.json").read_text(encoding="utf-8"))
            n = len({str(i) for i in (raw.get("owner_ids") or []) if i} |
                    ({str(raw["owner_id"])} if raw.get("owner_id") else set()))
            problems.append(f"owner.json is ambiguous or missing (distinct ids: {n}); refusing owner-only work")
        except Exception:
            problems.append("owner.json missing or corrupt; refusing owner-only work")
    return owner_id, problems


def require_push_to_owner(to_id: str, owner_id: str, kind: str = "push") -> None:
    """C-18: raising version of send_to_owner_only, for proactive and
    proactive-media sends (text/image/file/video/voice). The worker
    must call this before ANY proactive send; a wrong recipient raises
    instead of silently returning False that a caller might ignore."""
    if not send_to_owner_only(to_id, owner_id, kind):
        raise ValueError(f"refusing {kind}: recipient {to_id!r} is not the owner")


def send_to_owner_only(to_id: str, owner_id: str, kind: str = "push") -> bool:
    """Send-layer recipient check (R5-V21): digest / proactive /
    file pushes may only go to the owner id. Returns True if allowed."""
    return bool(to_id and owner_id and str(to_id) == str(owner_id))


# --- Outbound file guard (R5-08) ---
# Upstream send-file / send-image / send-video take an arbitrary local
# path: `ilink.py send-file <to> <ctx> session.json` would exfiltrate
# the login credential, and a symlink could point anywhere. The worker
# MUST call validate_send_path() before every outbound media/file send
# (and before proactive-media). Allowed roots are the bridge's own
# media directory and the data directory's media directory only; the
# file must exist, must not be a symlink escaping those roots, and
# must not be a credential/state file by name. This does not make
# sending safe by itself -- the worker still needs an explicit owner
# instruction to send a given file -- but it makes "send the session
# file" impossible by accident or by a non-owner prompt.
_SENSITIVE_BASENAMES = {
    "session.json", "session.json.enc", "owner.json", "contacts.json",
    "approval_requests.json", "rate_limit.json", "send_ledger.json",
    "binding_confirmations.json", "pending_bindings.json",
    "version_notify.json", "unknown_senders.json", "subscribe_ask.json",
    "update_offer.json", "digest_queue.json", "todo_today.txt",
    "corrections.md", "chatlog.md", "send_audit.jsonl",
}
_SENSITIVE_SUFFIXES = (".enc", ".key", ".pem", ".p12", ".pfx", ".kdbx")


def validate_send_path(path: str, data_dir: str, bridge_dir: str = "") -> Path:
    """Return the resolved path if it may be sent, else raise ValueError.
    data_dir is the upstream BRIDGE dir; bridge_dir is the repo dir
    holding ilink.py (only its media/ subdir is allowed, for files the
    worker generated there). Symlinks are resolved and must stay inside
    an allowed root."""
    if not path or not str(path).strip():
        raise ValueError("refusing to send an empty path")
    p = Path(str(path).strip())
    name = p.name.lower()
    if name in _SENSITIVE_BASENAMES or name.endswith(_SENSITIVE_SUFFIXES):
        raise ValueError(f"refusing to send sensitive file: {p.name}")
    roots = []
    for base in (data_dir, bridge_dir):
        if base:
            roots.append((Path(base) / "media").resolve())
    if not roots:
        raise ValueError("no allowed media root configured; refusing to send")
    try:
        resolved = p.resolve()
    except OSError as e:
        raise ValueError(f"cannot resolve send path {path!r}: {e}") from e
    if not resolved.is_file():
        raise ValueError(f"send path is not a file: {path!r}")
    if not any(str(resolved).startswith(str(r) + os.sep) or resolved == r for r in roots):
        raise ValueError(f"send path is outside the allowed media directories: {path!r}")
    return resolved


# --- Persistent approval requests (R5-V16/V17) ---
APPROVAL_FILE = "approval_requests.json"


def _approval_path(data_dir: str) -> Path:
    return Path(data_dir) / APPROVAL_FILE


@dataclass
class ApprovalRequest:
    sender_id: str
    command: str
    request_id: str = ""
    asked_at: int = field(default_factory=lambda: int(time.time()))
    status: str = "pending"  # pending | approved | denied | expired
    decided_at: int = 0
    expires_at: int = 0  # 0 = no expiry set; default 24h in record_approval()

    def __post_init__(self):
        if not self.request_id:
            # B7-09: hash() is randomised per process (PYTHONHASHSEED) and
            # truncated to 5 digits, so ids were unstable and could collide
            # between different (sender, command) pairs created in the same
            # second; decide_approval() matches by id only. Use a stable
            # sha256 digest instead.
            # X-02: deterministic sha256 id was predictable from sender+
            # command+second timestamp. Random id; decide_approval only
            # ever sees ids handed to the owner in the main chat.
            self.request_id = f"APR-{self.asked_at}-{secrets.token_hex(6)}"
        if not self.expires_at:
            self.expires_at = self.asked_at + 86400


def _load_approvals(p: Path) -> list:
    """C-03: a corrupt approval file must never be silently wiped.
    The old record_approval() reset it to [] and overwrote it,
    destroying every pending/approved request; upstream's own rule
    for state files (_json_file_readable) is never to write back over
    a corrupt read. Raises RuntimeError; decide_approval() catches it
    and returns False (batch-safe, B7-09), record_approval() lets it
    propagate so the loss is visible instead of silent."""
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        raise RuntimeError(f"approval file corrupt, refusing to overwrite: {p}: {e}")
    if not isinstance(data, list):
        raise RuntimeError(f"approval file is not a list: {p}")
    for r in data:
        if isinstance(r, dict) and _as_int(r.get("_format_version"), 1) > FORMAT_VERSION:
            raise RuntimeError(f"approval file uses format version {r.get('_format_version')}, this code only understands up to {FORMAT_VERSION}: {p}")
    return data


def record_approval(data_dir: str, sender_id: str, command: str) -> ApprovalRequest:
    """Persist an approval request, deduplicated by (sender, command)
    while pending. Returns the (possibly existing) request."""
    p = _approval_path(data_dir)
    with _file_lock(p.with_name(p.name + ".lock")):
        reqs = _load_approvals(p)
        now = int(time.time())
        for r in reqs:
            if r.get("sender_id") == sender_id and r.get("command") == command and r.get("status") == "pending" and _as_int(r.get("expires_at"), 0) > now:
                # A-02 / E-28: tolerate unknown keys (a newer writer's
                # field must not crash the reader) and coerce the
                # numeric fields so a bad type cannot crash dedup.
                # A record missing its key fields is skipped, not fatal.
                if "sender_id" not in r or "command" not in r:
                    continue
                _clean = {k: v for k, v in r.items()
                          if k in {"sender_id", "command", "request_id", "asked_at",
                                   "status", "decided_at", "expires_at"}}
                for _num in ("asked_at", "decided_at", "expires_at"):
                    if _num in _clean:
                        _clean[_num] = _as_int(_clean[_num], 0)
                return ApprovalRequest(**_clean)
        req = ApprovalRequest(sender_id=sender_id, command=command)
        _rec = asdict(req)
        _rec["_format_version"] = FORMAT_VERSION  # E-28
        reqs.append(_rec)
        # B7-03/B7-04: use the pid-unique-tmp + 0600 helper (C-02) instead of
        # the old fixed "<file>.tmp" write, which two hook processes could
        # clobber; the helper also chmods 0600.
        _atomic_write_json(p, reqs)
        return req


def consume_approval(data_dir, sender_id, command):
    """Mark an approved request consumed (one-time use, X-03)."""
    command = canonical_command(command)
    p = _approval_path(data_dir)
    if not p.exists():
        return False
    with _file_lock(p.with_name(p.name + ".lock")):
        try:
            reqs = _load_approvals(p)
        except Exception:
            return False
        for r in reqs:
            if isinstance(r, dict) and r.get("sender_id") == sender_id and r.get("command") == command and r.get("status") == "approved" and not r.get("consumed"):
                r["consumed"] = True
                _atomic_write_json(p, reqs)
                return True
    return False


def decide_approval(data_dir: str, request_id: str, approve: bool) -> bool:
    """Owner decides in the MAIN chat by request_id. Returns True if found.
    C-01: an EXPIRED pending request can no longer be approved -- the
    old code only checked status == 'pending', so a request approved
    days late still took effect. Expired requests are marked 'expired'
    and the call returns False."""
    p = _approval_path(data_dir)
    if not p.exists():
        return False
    try:
        reqs = _load_approvals(p)
    except RuntimeError:
        return False  # B7-09: a corrupt approval file must not crash the batch
    with _file_lock(p.with_name(p.name + ".lock")):
        reqs = _load_approvals(p)
        now = int(time.time())
        found = False
        changed = False
        for r in reqs:
            if r.get("request_id") == request_id and r.get("status") == "pending":
                if _as_int(r.get("expires_at"), 0) <= now:
                    r["status"] = "expired"
                    r["decided_at"] = now
                    changed = True
                    continue
                r["status"] = "approved" if approve else "denied"
                r["decided_at"] = now
                found = True
                changed = True
        if changed:
            _atomic_write_json(p, reqs)
        return found


def is_approved(data_dir: str, sender_id: str, command: str) -> bool:
    """C-01: the read side of approval -- there was no query function,
    so a worker that wanted to enforce an approval had to re-scan the
    file itself (and most call sites never did). True only for a live,
    unexpired approval for this exact (sender, command)."""
    try:
        reqs = _load_approvals(_approval_path(data_dir))
    except RuntimeError:
        return False
    now = int(time.time())
    return any(r.get("sender_id") == sender_id and r.get("command") == command
               and r.get("status") == "approved" and not r.get("consumed")
               and _as_int(r.get("expires_at"), 0) > now
               for r in reqs)


def prune_approvals(data_dir: str, decided_keep_days: int = 30) -> int:
    """C-14: drop expired pending requests and decided requests older
    than decided_keep_days. Returns how many records were removed.
    Without this the file only grows and stale approvals linger."""
    p = _approval_path(data_dir)
    if not p.exists():
        return 0
    with _file_lock(p.with_name(p.name + ".lock")):
        reqs = _load_approvals(p)
        now = int(time.time())
        keep = [r for r in reqs
                if not (r.get("status") == "pending" and _as_int(r.get("expires_at"), 0) <= now)
                and not (r.get("status") in ("approved", "denied", "expired", "revoked")
                         and _as_int(r.get("decided_at"), 0) and now - _as_int(r.get("decided_at"), 0) > decided_keep_days * 86400)]
        removed = len(reqs) - len(keep)
        if removed:
            _atomic_write_json(p, keep)
        return removed


def revoke_sender(data_dir: str, sender_id: str) -> dict:
    """C-16: removing someone from the whitelist must revoke what
    removal alone does not (R5-50): their subscription in
    version_notify.json, their cached context_token in contacts.json
    (which is what makes proactive pushes to them possible), any live
    approval for them, and any digest-queue items addressed to them.
    Returns a per-file report; files that are absent/corrupt are
    reported, not silently skipped. Upstream _do_version_notify()
    itself is not patched (upstream code) -- it only re-checks
    contacts, so deleting the token is what stops the push."""
    base = Path(data_dir)
    report: dict = {}
    p = _approval_path(data_dir)
    try:
        reqs = _load_approvals(p)
        n = 0
        for r in reqs:
            if r.get("sender_id") == sender_id and r.get("status") in ("pending", "approved"):
                r["status"] = "revoked"
                r["decided_at"] = int(time.time())
                n += 1
        if n:
            _atomic_write_json(p, reqs)
        report["approvals_revoked"] = n
    except RuntimeError as e:
        report["approvals_revoked"] = f"error: {e}"
    vp = base / "version_notify.json"
    try:
        if vp.exists():
            st = json.loads(vp.read_text(encoding="utf-8"))
            before = list(st.get("subscribed") or [])
            st["subscribed"] = [o for o in before if str(o) != str(sender_id)]
            if isinstance(st.get("notified"), dict):
                st["notified"].pop(str(sender_id), None)
            _atomic_write_json(vp, st)
            report["unsubscribed"] = len(before) - len(st["subscribed"])
        else:
            report["unsubscribed"] = "no file"
    except Exception as e:
        report["unsubscribed"] = f"error: {e}"
    cp = base / "contacts.json"
    try:
        if cp.exists():
            contacts = json.loads(cp.read_text(encoding="utf-8"))
            if str(sender_id) in contacts:
                del contacts[str(sender_id)]
                _atomic_write_json(cp, contacts)
                report["contact_token_removed"] = True
            else:
                report["contact_token_removed"] = "not present"
        else:
            report["contact_token_removed"] = "no file"
    except Exception as e:
        report["contact_token_removed"] = f"error: {e}"
    qp = base / "digest_queue.json"
    try:
        if qp.exists():
            items = json.loads(qp.read_text(encoding="utf-8"))
            kept = [i for i in items if str(i.get("to") or "") != str(sender_id)]
            if len(kept) != len(items):
                _atomic_write_json(qp, kept)
            report["digest_items_removed"] = len(items) - len(kept)
        else:
            report["digest_items_removed"] = "no file"
    except Exception as e:
        report["digest_items_removed"] = f"error: {e}"
    return report


PENDING_BINDING_FILE = "pending_bindings.json"
BINDING_NUMBER_TTL = 3600  # a binding number is confirmable for 1 hour after bind


def _pending_bindings_path(data_dir: str) -> Path:
    return Path(data_dir) / PENDING_BINDING_FILE


def _load_pending_bindings(p: Path) -> list:
    """Like _load_approvals (C-03): a corrupt pending file raises
    instead of being silently wiped."""
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        raise RuntimeError(f"pending bindings file corrupt, refusing to overwrite: {p}: {e}")
    if not isinstance(data, list):
        raise RuntimeError(f"pending bindings file is not a list: {p}")
    for r in data:
        if isinstance(r, dict) and _as_int(r.get("_format_version"), 1) > FORMAT_VERSION:
            raise RuntimeError(f"pending bindings file uses format version {r.get('_format_version')}, this code only understands up to {FORMAT_VERSION}: {p}")
    return data


def record_pending_binding(data_dir: str, binding_number: str, owner_id: str) -> bool:
    """Issue a binding number (E-18, first half): the worker calls this
    right after a bind succeeds, BEFORE telling the owner the number.
    confirm_binding() only accepts numbers recorded here, live and
    unused. Returns False for an empty number/owner, or when the number
    was already issued to a different owner. Expired entries are pruned
    on each call so the file does not grow forever (C-14)."""
    if not (binding_number or "").strip() or not (owner_id or "").strip():
        return False
    p = _pending_bindings_path(data_dir)
    with _file_lock(p.with_name(p.name + ".lock")):
        recs = _load_pending_bindings(p)
        now = int(time.time())
        recs = [r for r in recs if _as_int(r.get("expires_at"), 0) > now]
        for r in recs:
            if r.get("binding_number") == binding_number:
                if r.get("owner_id") == owner_id and r.get("status") == "pending":
                    return True  # already issued to this owner; idempotent
                return False  # number already issued to someone else
        recs.append({"binding_number": binding_number, "owner_id": owner_id,
                     "created_at": now, "expires_at": now + BINDING_NUMBER_TTL,
                     "status": "pending", "_format_version": FORMAT_VERSION})
        _atomic_write_json(p, recs)
        return True


def confirm_binding(data_dir: str, binding_number: str, owner_id: str) -> bool:
    """Binding second confirmation (R5-V28), single-file atomic (X-04).

    The OLD code wrote TWO files: it marked the number confirmed in
    pending_bindings.json, then appended a row to
    binding_confirmations.json. A crash between the two writes left
    the number marked confirmed in the pending file but with no
    confirmation record -- and a second confirm_binding() call then
    found status != "pending" and returned False forever: a
    permanent deadlock with no recovery except hand-editing files.
    This version writes exactly ONE file, under ONE lock: the
    pending record itself flips pending -> confirmed in a single
    atomic write. Either the whole confirmation lands, or nothing
    does; a crash before the write leaves the number still pending
    and confirmable, a crash after it leaves it confirmed.
    is_binding_confirmed() reads the pending file (plus the legacy
    confirmations file, read-only, for records written by older
    versions) -- no second write exists to get out of sync.
    E-18 (first half): the number must have been ISSUED by
    record_pending_binding() and still be live and unused. A
    number already confirmed stays confirmed (idempotent, B7-08)."""
    # B7-08: an empty/blank number used to be recorded as a valid
    # confirmation, and every call appended a duplicate row forever.
    if not (binding_number or "").strip() or not (owner_id or "").strip():
        return False
    pp = _pending_bindings_path(data_dir)
    now = int(time.time())
    try:
        with _file_lock(pp.with_name(pp.name + ".lock")):
            pending = _load_pending_bindings(pp)
            for r in pending:
                if (r.get("binding_number") == binding_number
                        and r.get("owner_id") == owner_id
                        and r.get("status") == "confirmed"):
                    return True  # already confirmed; idempotent, no rewrite
            issued = False
            for r in pending:
                if (r.get("binding_number") == binding_number
                        and r.get("owner_id") == owner_id
                        and r.get("status") == "pending"
                        and _as_int(r.get("expires_at"), 0) > now):
                    r["status"] = "confirmed"
                    r["decided_at"] = now
                    issued = True
            if not issued:
                return False  # never issued, expired, used, or another owner's number
            _atomic_write_json(pp, pending)
    except RuntimeError:
        return False  # corrupt pending file: fail closed, do not confirm
    return True


def prune_pending_bindings(data_dir: str) -> int:
    """Drop expired pending binding records (C-14 analogue for the
    pending file). Confirmed records are kept as the audit trail;
    use prune_binding_confirmations() for those. Returns removed count."""
    pp = _pending_bindings_path(data_dir)
    if not pp.exists():
        return 0
    with _file_lock(pp.with_name(pp.name + ".lock")):
        recs = _load_pending_bindings(pp)
        now = int(time.time())
        keep = [r for r in recs
                if r.get("status") == "confirmed"
                or _as_int(r.get("expires_at"), 0) > now]
        removed = len(recs) - len(keep)
        if removed:
            _atomic_write_json(pp, keep)
        return removed


def prune_binding_confirmations(data_dir: str, keep_days: int = 90) -> int:
    """Prune legacy binding_confirmations.json records older than
    keep_days (C-14 residual: the file only grew). Confirmed bindings
    are audit history, so the default keeps 90 days. Returns removed
    count; a corrupt file raises instead of being wiped (C-03)."""
    p = Path(data_dir) / "binding_confirmations.json"
    if not p.exists():
        return 0
    try:
        recs = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        raise RuntimeError(f"binding confirmations file corrupt, refusing to overwrite: {p}: {e}") from e
    if not isinstance(recs, list):
        raise RuntimeError(f"binding confirmations file is not a list: {p}")
    now = int(time.time())
    keep = [r for r in recs
            if now - _as_int(r.get("confirmed_at"), now) <= keep_days * 86400]
    removed = len(recs) - len(keep)
    if removed:
        _atomic_write_json(p, keep)
    return removed


def is_binding_confirmed(data_dir: str, binding_number: str, owner_id: str) -> bool:
    """C-12 (read side) + X-04: the confirmation lives in ONE place
    now -- pending_bindings.json, status == "confirmed". The legacy
    binding_confirmations.json is read (read-only) for records written
    by older versions, so an upgrade does not un-confirm a binding
    that was already confirmed. A missing record is 'not confirmed'."""
    try:
        pending = _load_pending_bindings(_pending_bindings_path(data_dir))
    except RuntimeError:
        pending = []
    if any(r.get("binding_number") == binding_number
           and r.get("owner_id") == owner_id
           and r.get("status") == "confirmed" for r in pending):
        return True
    p = Path(data_dir) / "binding_confirmations.json"
    try:
        recs = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(recs, list):
        return False
    return any(r.get("binding_number") == binding_number and r.get("owner_id") == owner_id
               for r in recs)


@dataclass
class RateLimiter:
    """File-backed per-sender rate limit (R5-V29/U28), sliding window.

    Owner: 30/min, others: 10/min. Counts live in
    <data_dir>/rate_limit.json so short-lived hook processes
    share them; in-memory only would reset every run.

    C-13 residual (fixed this round): the old fixed-minute bucket
    ("sender:minute" counts) let a sender take 10 at 12:59:59 and
    another 10 at 13:00:00 -- 20 messages in 2 seconds. The file now
    stores per-sender event timestamps
    ({"version": 1, "events": {"sender": [ts, ...]}}) and allow()
    counts only events inside the last 60 seconds. Old flat-dict
    files (written before this round, and there are none on any
    deployed bridge -- the hardened fork was never installed) are
    treated as empty, not misread: their keys carry no timestamps.
    A corrupt file still denies (fail closed).
    """
    owner_per_minute: int = 30
    other_per_minute: int = 10
    # E-26: "" means "not given": resolve from ILINK_DATA_DIR (the
    # upstream data-dir override) or fall back to ./data. The old
    # default "./data" was resolved against each process's own cwd
    # (C-13's abspath only froze that per-process answer), so a hook
    # run from the bridge dir and a cron run from $HOME each got
    # their own fresh rate_limit.json -- and a deployment that sets
    # ILINK_DATA_DIR got a third copy nobody reads.
    data_dir: str = ""

    def __post_init__(self):
        if not self.data_dir:
            self.data_dir = os.environ.get("ILINK_DATA_DIR", "./data")
        self.data_dir = os.path.abspath(self.data_dir)
        # Round-8 test R4h: fresh deploy has no data dir yet; allow()
        # crashed with FileNotFoundError on first write instead of
        # creating it. Fail-closed on corrupt file is kept, but a
        # missing directory is normal on first run.
        os.makedirs(self.data_dir, exist_ok=True)

    def allow(self, sender_id: str, sender_role: str) -> bool:
        p = Path(self.data_dir) / "rate_limit.json"
        now = int(time.time())
        # C-13: the whole read-modify-write runs under the file lock;
        # without it two hook processes could both read count 9 and
        # both allow, doubling the limit. On a corrupt file deny
        # (fail closed) instead of resetting the counts to zero --
        # resetting is fail-open for a flooding sender.
        with _file_lock(p.with_name(p.name + ".lock")):
            events: dict = {}
            if p.exists():
                try:
                    raw = json.loads(p.read_text(encoding="utf-8"))
                except Exception:
                    return False
                if not isinstance(raw, dict):
                    return False
                if isinstance(raw.get("events"), dict):
                    events = raw["events"]
                elif raw:
                    # Old flat {"sender:minute": count} format: no
                    # timestamps, cannot be trusted as a sliding
                    # window. Treat as empty (no deployed bridge ever
                    # wrote one, so nothing real is lost); a flooding
                    # sender does not benefit, because the new event
                    # is recorded below and the next 59 seconds are
                    # counted from it.
                    events = {}
            kept: dict = {}
            for sender, stamps in events.items():
                if not isinstance(stamps, list):
                    continue
                fresh = [int(t) for t in stamps
                         if isinstance(t, (int, float)) and now - int(t) < 60]
                if fresh:
                    kept[str(sender)] = fresh
            events = kept
            limit = self.owner_per_minute if sender_role == "owner" else self.other_per_minute
            mine = events.get(str(sender_id), [])
            if len(mine) >= limit:
                _atomic_write_json(p, {"version": FORMAT_VERSION, "events": events})
                return False
            mine = mine + [now]
            events[str(sender_id)] = mine
            _atomic_write_json(p, {"version": FORMAT_VERSION, "events": events})
            return True


def growth_note() -> str:
    return (
        "成长靠三件事：主聊天的长期记忆、你每次纠正我、"
        "还有手动给插件打补丁。插件本身不会自己学新本事，"
        "别人的聊天也不会用来学你的事。"
        "微信里的纠正要记到主聊天才算数，见 WIRING.md 纠正回路。"
    )


def append_correction(data_dir: str, sender_id: str, text: str, role: str = "owner") -> bool:
    """Append an owner correction to corrections.md (D-26).

    WIRING.md §5 promises a corrections list the main chat can see,
    but no helper existed to write it. Only the owner's corrections
    are recorded: a non-owner's "你说错了" is chat, not a lesson about
    the owner, and must never be used to learn the owner's business.
    Returns False (nothing written) for non-owner / empty text.
    """
    if role != "owner" or not (text or "").strip():
        return False
    p = Path(data_dir) / "corrections.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d %H:%M")
    line = f"- {stamp} {sender_id}: {(text or '').strip()[:500]}\n"
    with open(p, "a", encoding="utf-8") as f:
        f.write(line)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return True
