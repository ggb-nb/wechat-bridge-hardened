"""Practical add-ons for the hardened WeChat bridge.
Standalone helpers, no bridge import. Wiring is in WIRING.md:
the worker must call these explicitly; nothing here runs by itself.
HONEST STATUS (5-round review, U01/B11): helper functions, NOT a
running service. Commands marked "未接通" return an honest message
instead of promising a callback that does not exist.
"""
import argparse
import contextlib
import json
import os
import re
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

# C-05: REFUSAL used to be lazily imported inside handle_quick_command;
# if access_control was not importable at that point, the non-owner
# branch raised ImportError instead of refusing. Import once at the
# top with the same literal as fallback, so refusal never depends on
# an import succeeding mid-batch.
try:
    from access_control import REFUSAL as _REFUSAL
except Exception:  # pragma: no cover - access_control missing
    _REFUSAL = "这个我不能说，你直接问他本人。"
REFUSAL = _REFUSAL

# E-13 residual: the digest queue used to do bare read-modify-write
# while access_control's state files all run under _file_lock; two
# overlapping runs (07:30 cron vs a late DND enqueue) could lose or
# duplicate items. Reuse the same lock; if access_control cannot be
# imported at all, fall back to no locking (same degradation as the
# upstream no-fcntl policy) rather than failing the queue.
try:
    from access_control import _file_lock as _digest_lock
except Exception:  # pragma: no cover - access_control missing
    @contextlib.contextmanager
    def _digest_lock(lock_path):
        yield

try:
    TZ = ZoneInfo("Asia/Shanghai")
except Exception:
    TZ = timezone(timedelta(hours=8))  # D2-25 fallback, no tzdata
DND_START_HOUR = 23
DND_END_HOUR = 7
DIGEST_HOUR = 7
DIGEST_MINUTE = 30
DIGEST_SECTIONS = ["学习", "生活"]
# E-25: ACCESS_CONTROL below is documentation ONLY -- it is never
# read by any code. The enforced rule lives in access_control.py
# (PRIVILEGED_COMMANDS / handle_for_role / can_use_command). Do not
# edit this dict expecting behaviour to change; edit access_control.
# (The old ALLOWED_GROUPS list next to it was dead too and is deleted:
# nothing read it, but a maintainer could mistake it for the real
# group allow-list.)
ACCESS_CONTROL = {
    "owner": "全部权限：聊天 + 工具 + 主动推送 + 批复他人权限",
    "others": "仅聊天：闲聊、问答，不调用任何工具，不查本人任何资料",
    "approval_rule": "其他人要任何超出聊天的权限，先停下，在 Muse 主聊天里问本人批复，本人没说同意就不做",
    "privacy_rule": "对其他人绝不透露本人隐私，问到了就回：这个我不能说，你直接问他本人",
}
SUPPORTED_INBOUND = ["文字", "图片", "文件", "视频（只收文件，看不了画面）", "语音（只收 .silk 文件，不转文字）"]
SUPPORTED_OUTBOUND = ["文字", "图片", "文件", "视频"]  # F1-16: upstream send-video/proactive-video exist; voice stays out (channel drops it)
MEDIA_MAX_BYTES = 100 * 1024 * 1024
MEDIA_FAILURE_REPLIES = {
    "too_large": "文件太大了，100MB 以上收不了，拆小一点再发我。",
    "download_failed": "这个文件没收到，你再发一次。",
    "unsupported_format": "这个格式我打不开，换个常见格式发我。",
    "video_unreadable": "视频收到了，但我看不了画面，你用文字跟我说一下里面是什么。",
}
HUMAN_CHAT = True
HUMAN_CHAT_STYLE = {
    "short_sentences_first": True,
    "conclusion_first": True,
    # max_bubbles 是期望值：短回复 ≤3 条；长内容为保内容不丢可超 3 条
    # （D-04：旧代码把溢出部分并进第 3 条，会造出一条巨型消息）。
    "max_bubbles": 3,
    # 每条气泡上限（字符数），超了按句切、句内硬切；上游 ilink.py
    # 取回文本里没找到发送文本长度上限，这个 300 是我方自定保守值。
    "max_bubble_chars": 300,
    "banned_phrases": [
        "作为AI", "作为 AI", "作为一个AI", "作为一个 AI", "作为人工智能",
        "作为语言模型", "我是一个AI", "我是AI助手", "我是 AI 助手",
        "As an AI", "In summary",
        "很高兴为您服务", "很高兴为你服务", "请问有什么可以帮您",
        "请问还有什么可以帮您", "希望对你有帮助", "如果还有其他问题",
        "以下是", "首先", "其次", "最后", "总的来说", "综上所述", "in summary",
    ],
    "keep_emotion_continuous": True,
    "allow_long_sentence_for_technical": True,
    # 2026-12-07 用户要求：平时聊天也要自己用梗。不是只在被问
    # “查梗”时才解释，而是日常回复里自然地带梗、接梗，像真人
    # 聊天一样。规则：只用查过/确定意思的梗，不编梗、不硬塞；
    # 一个回复最多一个梗，严肃/正式/伤心话题不用梗；梗要贴合
    # 对方那句话的语境，不能为了用梗而用梗。
    "use_memes_in_daily_chat": True,
    "max_memes_per_reply": 1,
    "no_meme_topics": ["严肃", "正式", "伤心", "道歉", "报错", "生病"],
}
IDENTITY_ANSWER = "对，我是 Muse，你微信里的助手。"
# 直接问“是不是 AI”时诚实承认（D-20）。“看不出来是 AI”指平时说话
# 像人，不指被直接问到时撒谎；被问到就按这句答，不要编一个假身份。
IDENTITY_QUESTION_WORDS = [
    "是不是AI", "是不是 AI", "你是AI吗", "你是 AI 吗", "你是真人吗",
    "你是机器人吗", "你是机器人", "你是人还是AI", "你是人还是 AI",
    "你是Muse吗", "你是 Muse 吗",
]
# 收到语音/视频后没有文字可回时用的现成诚实回复（D-19）。
# 语音只收 .silk 文件，不转文字；视频只收文件，看不了画面。
VOICE_RECEIVED_REPLY = "收到一条语音，不过我听不了语音内容，你打字跟我说吧。"
VIDEO_RECEIVED_REPLY = MEDIA_FAILURE_REPLIES["video_unreadable"]
# 限流时最多回一次的提示（D-13），不要每条超限消息都回。
RATE_LIMIT_REPLY = "你发得太快了，歇一分钟再发我。"


def is_identity_question(text: str) -> bool:
    """True if the USER's message asks whether the bot is AI/human.

    Call this on the user's incoming text BEFORE generating a reply
    (D-20): humanize_reply() only sees the generated reply, so it can
    only catch the question when Muse's wording happens to echo it
    (and B7-06 further gates that on reply length <= 12).
    """
    t = (text or "").strip()
    if len(t) > 12:  # U4-04: long messages carry real requests, don't swallow them
        return False
    return any(w in t for w in IDENTITY_QUESTION_WORDS)


def _split_sentences(text: str) -> list[str]:
    """Split Chinese/English text into sentences.

    D-01: the old regex required whitespace after 。！？ (``(?<=[。！？])\\s+``),
    but normal Chinese has no space after 。, so a whole paragraph came
    back as one bubble and humanize_reply() silently did nothing.
    Now: split after 。！？；… with or without a space; split after
    .!? only when followed by a space + a capital/Chinese/quote char,
    so "3.14" and "e.g." are not split (R5-59 English behaviour kept).
    """
    parts = re.split(
        r"(?<=[。！？；…])\s*|(?<=[.!?])\s+(?=[A-Z\u4e00-\u9fff\"“‘（(\[])",
        text,
    )
    return [p.strip() for p in parts if p.strip()]


def _split_long_part(part: str, cap: int) -> list[str]:
    if len(part) <= cap:
        return [part]
    return [part[i:i + cap] for i in range(0, len(part), cap)]


def _split_with_code_blocks(text: str) -> list[str]:
    """Split text containing ``` fences without breaking code.

    Each fenced block is chunked line-by-line (never mid-line) into
    pieces of at most max_bubble_chars including the fence lines, and
    every piece keeps the opening fence + language tag and a closing
    fence, so each bubble is valid markdown on its own. Text outside
    fences goes through the normal sentence splitter. An unclosed
    fence is closed at the end of the text (the sender's fence was
    already broken; returning it whole would be worse)."""
    cap = HUMAN_CHAT_STYLE["max_bubble_chars"]
    out: list[str] = []
    pos = 0
    for m in re.finditer(r"```[^\n]*\n", text):
        before = text[pos:m.start()].strip()
        if before:
            out.extend(humanize_reply(before))
        fence = m.group(0).rstrip("\n")
        end = text.find("```", m.end())
        if end == -1:
            body, pos = text[m.end():], len(text)
            closed = True
        else:
            body, pos = text[m.end():end], end + 3
        lines = body.split("\n")
        chunk_lines: list[str] = []
        chunk_len = len(fence) + 4  # opening fence + closing fence + newlines
        for line in lines:
            if chunk_lines and chunk_len + len(line) + 1 > cap:
                out.append(fence + "\n" + "\n".join(chunk_lines) + "\n```")
                chunk_lines, chunk_len = [], len(fence) + 4
            chunk_lines.append(line)
            chunk_len += len(line) + 1
        out.append(fence + "\n" + "\n".join(chunk_lines) + "\n```")
    tail = text[pos:].strip()
    if tail:
        out.extend(humanize_reply(tail))
    return [b for b in out if b.strip()]


def media_failure_reply(reason: str) -> str:
    """Map a media failure reason to the fixed user-facing reply (D-19).

    Reasons: too_large / download_failed / unsupported_format /
    video_unreadable. Unknown reasons fall back to download_failed
    instead of leaking an internal error string to the user.
    """
    return MEDIA_FAILURE_REPLIES.get(reason) or MEDIA_FAILURE_REPLIES["download_failed"]


def voice_message_gate(sender_role: str) -> str | None:
    """C-19: a non-owner's voice message bypasses every text gate --
    there is no transcript to keyword-check (upstream has no ASR;
    voice arrives as a .silk file only). The gate is therefore
    behavioural, not textual: a non-owner's voice is answered with
    the fixed honest reply and is NEVER routed to the LLM or to any
    owner-data lookup. The owner's voice gets None (normal handling:
    the owner may dictate, the worker still cannot transcribe it,
    but the owner is allowed to ask). Returns the fixed reply for a
    non-owner, None otherwise."""
    if sender_role == "owner":
        return None
    return VOICE_RECEIVED_REPLY


def touch_lease(processing_path: str) -> bool:
    """B7-12 (code half): touch the hook's processing/claim file to
    renew the 10-minute lease. The worker must call this at least
    every 60 seconds while a batch is being worked on; without it
    the hook re-queues the batch and a second worker replies twice.
    Returns False when there is nothing to touch (no such file)."""
    p = Path(processing_path)
    if not p.exists():
        return False
    try:
        now = time.time()
        os.utime(p, (now, now))
        return True
    except OSError:
        return False


def media_reply_for_inbound(item_type: int) -> str | None:
    """Honest ready-made reply for an inbound voice/video message (D-19).

    item_type follows upstream ilink.py: 3 = voice (.silk, no transcript),
    5 = video (file received, picture not viewable). Returns None for
    text/image/file, which the worker handles normally.
    """
    if item_type == 3:
        return VOICE_RECEIVED_REPLY
    if item_type == 5:
        return VIDEO_RECEIVED_REPLY
    return None


def can_send(kind: str) -> bool:
    """True if kind may be sent outbound. Voice is always False (D-19):
    upstream send-voice exists but the channel silently drops outbound
    voice, so attempting it looks like a sent message that never arrives.
    """
    return (kind or "").strip() in SUPPORTED_OUTBOUND


# --- Stickers (表情包) ---
# How it works, read from upstream ilink.py (read-only, never run):
# upstream has NO sticker/emoji item type. ITEM_TYPE_NAMES is
# {1: text, 2: image, 3: voice, 4: file, 5: video}. A sticker is
# therefore sent as an IMAGE (type 2) via
#   ilink.py send-image <to> <ctx> <path>
# which uploads it with media_type 2 -> IMG(1) through getuploadurl
# + AES-encrypted CDN upload (_upload_media / cmd_send_media).
# Honest limits -- do not promise more than this:
# - CAN send: local image-format stickers (jpg/png/gif/webp) stored
#   under data/stickers/. Inbound stickers also arrive as image
#   items (type 2); there is no reliable way to tell a sticker
#   apart from an ordinary photo.
# - CANNOT send: WeChat emoji-store (paid) stickers, native animated
#   emoji, or any "emoji" the iLink channel does not expose -- the
#   protocol simply has no such message type.
# - GIF is sent as an image; whether the WeChat client animates it
#   is NOT verified -- do not promise animation.
# - Adding a sticker is manual/owner-only: put the image file in
#   data/stickers/ (from the main chat / file drop). There is no
#   "save the sticker someone just sent me" function yet -- an
#   inbound image would first have to be downloaded by poll, and
#   that step is not wired.
# Roles: a sticker reply is ordinary chat, so a non-owner may
# receive one in an ongoing chat (it carries no owner data); a
# proactive sticker push is owner-only (require_push_to_owner),
# and adding/listing the whole pack is owner-only in the main chat.
STICKER_DIR_NAME = "stickers"
STICKER_EXTS = {"jpg", "jpeg", "png", "gif", "webp"}
STICKER_HELP = ("表情包用法：发“发表情 开心”我就发那张表情；只发“发表情”我就"
                "列出已有的表情名字。表情包是当图片发的，不是微信表情商城"
                "那种原生表情，动图能不能动起来没验证过。")


def sticker_dir(data_dir=None) -> Path:
    """data/stickers/ under the (explicit) data dir."""
    return Path(_resolve_data_dir(data_dir)) / STICKER_DIR_NAME


def list_stickers(data_dir=None) -> list[str]:
    """Sorted sticker names (filename stems) present in data/stickers/."""
    d = sticker_dir(data_dir)
    if not d.is_dir():
        return []
    names = []
    for p in sorted(d.iterdir()):
        if p.is_file() and p.suffix.lower().lstrip(".") in STICKER_EXTS:
            names.append(p.stem)
    return names


def _sticker_tags(data_dir=None) -> dict:
    """Optional stickers.json: {"开心": ["开心", "高兴", "happy"], ...}.
    Missing/corrupt file -> {} (filename matching still works)."""
    p = sticker_dir(data_dir) / "stickers.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def find_sticker(query, data_dir=None):
    """Find a sticker by name/keyword. Exact stem first, then a
    substring match on the stem, then the optional stickers.json
    keyword tags. Returns a Path or None. Matching is case-insensitive
    for ASCII; Chinese matches as-is."""
    q = (query or "").strip()
    if not q:
        return None
    d = sticker_dir(data_dir)
    if not d.is_dir():
        return None
    qlow = q.lower()
    files = [p for p in sorted(d.iterdir())
             if p.is_file() and p.suffix.lower().lstrip(".") in STICKER_EXTS]
    for p in files:
        if p.stem.lower() == qlow:
            return p
    for p in files:
        if qlow in p.stem.lower():
            return p
    for stem, tags in _sticker_tags(data_dir).items():
        if isinstance(tags, list) and any(
                qlow in str(t).lower() for t in tags):
            cand = d / f"{stem}.png"
            for ext in ("png", "jpg", "jpeg", "gif", "webp"):
                cand = d / f"{stem}.{ext}"
                if cand.is_file():
                    return cand
    return None


def validate_sticker_path(path, data_dir=None):
    """Guard before sending a sticker file (cf. access_control.
    validate_send_path): the file must exist, live inside
    data/stickers/ (no symlink escape), have a whitelisted image
    extension, and be at most MEDIA_MAX_BYTES. Returns (ok, reason)."""
    try:
        base = sticker_dir(data_dir).resolve()
        p = Path(path).resolve()
    except OSError as e:
        return False, f"path error: {e}"
    if base not in p.parents and p != base:
        return False, "not inside data/stickers/"
    if p.suffix.lower().lstrip(".") not in STICKER_EXTS:
        return False, f"unsupported sticker format: {p.suffix or '(none)'}"
    try:
        size = p.stat().st_size
    except OSError:
        return False, "sticker file not found"
    if not p.is_file():
        return False, "sticker file not found"
    if size > MEDIA_MAX_BYTES:
        return False, "sticker file too large (>100MB)"
    return True, ""


def parse_sticker_command(text):
    """Parse '发表情 <名字>' / '表情 <名字>' / '发表情包 <名字>'.
    Returns (query, is_list): bare '发表情'/'表情' lists the pack
    (query None, is_list True). Returns None when the message is
    not a sticker command at all. This is chat flow, not a
    privileged quick command: it is checked BEFORE handle_quick_command
    (see WIRING.md), so a non-owner is not refused for asking for a
    sticker in chat -- a sticker carries no owner data."""
    t = (text or "").strip()
    for prefix in ("发表情包", "发表情", "表情包", "表情"):
        if t == prefix:
            return None, True
        if t.startswith(prefix):
            rest = t[len(prefix):].strip(" ：:，,")
            if rest:
                return rest, False
            return None, True
    return None


def sticker_reply(text, data_dir=None, sender_role="other"):
    """Handle one sticker command. Returns a dict the worker acts on,
    or None if the message is not a sticker command:
      {"kind": "send_image", "path": str} -- worker runs
          ilink.py send-image <to> <ctx> <path> [--key sticker-<name>]
          (reply mode; a proactive push needs require_push_to_owner first)
      {"kind": "list", "names": [...]}
      {"kind": "not_found", "query": str}
      {"kind": "help"} -- '发表情' with an empty pack.
    Non-owners may receive a sticker reply in chat; listing the pack
    is allowed too (names are just filenames, no owner data)."""
    parsed = parse_sticker_command(text)
    if parsed is None:
        return None
    query, is_list = parsed
    names = list_stickers(data_dir)
    if is_list:
        if not names:
            return {"kind": "help"}
        return {"kind": "list", "names": names}
    found = find_sticker(query, data_dir)
    if found is None:
        return {"kind": "not_found", "query": query}
    ok, reason = validate_sticker_path(found, data_dir)
    if not ok:
        return {"kind": "not_found", "query": query, "reason": reason}
    return {"kind": "send_image", "path": str(found)}


def sticker_ilink_args(path, to_user_id, context_token, key=None, data_dir=None):
    """Build the upstream send-image argv for a validated sticker file.
    The worker fills in <to>/<ctx> from the poll batch; this helper
    only fixes the argument order (send-image <to> <ctx> <path>).
    Raises ValueError on an unvalidated path -- call
    validate_sticker_path() first (same data_dir must be passed here)."""
    ok, reason = validate_sticker_path(path, data_dir)
    if not ok:
        raise ValueError(f"refusing to send sticker: {reason}")
    argv = ["send-image", str(to_user_id), str(context_token), str(path)]
    if key:
        argv += ["--key", str(key)]
    return argv


# --- 网络查梗 / 接梗 ---
# 用户 2026-12-07 要求：加个网络信息检索功能，希望可以接别人的梗。
# 诚实说明：桥本身没有联网搜索接口，不能自己上网查。
# 真正的查梗是 Muse worker 做的：worker 收到查梗请求后，用
# browser.search 上网查这个梗的意思、出处、最新用法，再回给你。
# 桥这边只做三件事：认出这是在查梗、把梗词抽出来、交给 worker，
# 绝不自己编一个梗的意思。
# 用法（微信里发）：
#   “查梗 哈基米” / “这个梗是什么意思 哈基米” / “接梗 哈基米”
#   只发“查梗”就回用法说明。
# 角色：查梗是普通聊天，非主人也可以问一个公开梗的意思；
# 但查梗绝不能因此查到主人的隐私，梗词里带人名/电话/学号等
# 一律先拒绝，见 access_control 的隐私规则。
MEME_COMMANDS = ("查梗", "接梗", "这个梗是什么意思", "梗是什么意思")
MEME_HELP = ("查梗用法：发“查梗 哈基米”我就上网查这个梗是什么意思、"
             "出自哪里、现在大家怎么用。只发“查梗”我就回这句用法说明。")


def parse_meme_query(text):
    """Parse a meme lookup. Returns (term, is_help) or None.

    '查梗 哈基米' -> ('哈基米', False); bare '查梗' -> (None, True).
    '接梗 X' is the same as '查梗 X' -- look it up, then reply in
    the same style so the user can use the reply to answer others.
    """
    t = (text or "").strip()
    for prefix in ("这个梗是什么意思", "梗是什么意思", "查梗", "接梗"):
        if t == prefix:
            return None, True
        if t.startswith(prefix):
            rest = t[len(prefix):].strip(" ：:，,")
            if rest:
                return rest, False
            return None, True
    return None


def meme_reply(text, data_dir=None, sender_role="other"):
    """Handle one meme query. Returns a dict the worker acts on, or None.

    {"kind": "lookup", "term": str} -- worker must web-search the term
        (browser.search) and reply with meaning / origin / current usage.
        The bridge MUST NOT invent a meaning here.
    {"kind": "help"} -- bare '查梗' / '接梗'.
    """
    parsed = parse_meme_query(text)
    if parsed is None:
        return None
    term, is_help = parsed
    if is_help or not term:
        return {"kind": "help"}
    return {"kind": "lookup", "term": term}


# --- 好用有趣：聊天 + 实用（2026-12-07 用户要求丰富插件） ---
# 原则：能本地算的本地算（随机、选择、运势按日期定），需要联网
# 的（天气、查词、查梗）只交给 worker 去查，桥不编数据、不假装
# 有 API。所有功能都是普通聊天，非主人也能用；涉及主人资料的
# （待办、提醒、日程）仍走 handle_quick_command / 权限门。
import hashlib
import random

COLD_JOKES = [
    "为什么程序员分不清万圣节和圣诞节？因为 Oct 31 == Dec 25。",
    "我问冰箱：你冷吗？它说：我很冷，但我很能装。",
    "为什么海鸥飞过海？因为它想看海的另一边有没有人等它。",
    "今天的我比昨天更聪明一点点——因为昨天我还没学会这句冷笑话。",
]
COMPLIMENTS = [
    "你今天这句话说得很有水平，我记下了。",
    "跟你聊天很舒服，思路又清楚。",
    "你这个想法不错，继续，我听着呢。",
]
EAT_CHOICES = ["米粉", "螺蛳粉", "炒饭", "面条", "饺子", "麻辣烫", "沙县小吃", "盖浇饭", "汉堡", "轻食沙拉"]
FORTUNE_LINES = ["宜：慢慢来，别急", "宜：先做最难的那一件", "宜：喝杯水，起来走走", "宜：给喜欢的人发条消息", "宜：早点睡，别熬"]


def _seeded_random(seed_text: str):
    """Deterministic per-day/per-person random: same person asking
    '今日运势' twice in one day gets the same answer (no re-roll
    shopping), different people/days differ."""
    h = hashlib.sha256(seed_text.encode("utf-8")).hexdigest()
    return random.Random(int(h[:16], 16))


def roll_dice(text=""):
    """'掷骰子' / '骰子' -> 1-6. '掷骰子 3个' -> three dice."""
    m = re.search(r"(\d+)", text or "")
    n = int(m.group(1)) if m else 1
    n = max(1, min(n, 5))
    return [random.randint(1, 6) for _ in range(n)]


def pick_one(options_text: str):
    """'帮我选 A B C' / '选一个 火锅 烧烤' -> one of the options.
    Returns None when fewer than 2 options are given."""
    opts = [o for o in re.split(r"[，,、\s]+", (options_text or "").strip()) if o]
    if len(opts) < 2:
        return None
    return random.choice(opts)


def what_to_eat():
    """'今天吃什么' -> one dish from EAT_CHOICES."""
    return random.choice(EAT_CHOICES)


def today_fortune(sender_id="", today=None):
    """'今日运势' -> one fortune line, deterministic per sender+day."""
    day = (today or datetime.now(TZ)).strftime("%Y-%m-%d")
    rng = _seeded_random(f"{sender_id}|{day}")
    return rng.choice(FORTUNE_LINES)


def cold_joke():
    """'讲个冷笑话' -> one joke."""
    return random.choice(COLD_JOKES)


def compliment():
    """'夸夸我' -> one compliment."""
    return random.choice(COMPLIMENTS)


def handle_fun_command(text, sender_id="", data_dir=None, sender_role="other"):
    """Dispatch fun/practical chat commands. Returns a dict or None.

    Local (answered here): 掷骰子 / 帮我选 / 今天吃什么 / 今日运势 /
    讲个冷笑话 / 夸夸我 / 早安 / 晚安.
    Lookup (worker must fetch, bridge never invents): 天气 X / 查词 X /
    翻译 X -> {"kind": "lookup", "type": "weather|word|translate", ...}.
    Owner-only (第 3 批起): 学习打卡 -- 非主人一律 REFUSAL，绝不把
    主人的打卡记录露给别人。
    """
    t = (text or "").strip()
    if t in ("掷骰子", "骰子") or t.startswith("掷骰子"):
        return {"kind": "dice", "result": roll_dice(t)}
    if t.startswith("帮我选") or t.startswith("选一个"):
        rest = t.replace("帮我选", "").replace("选一个", "").strip(" ：:，,")
        picked = pick_one(rest)
        if picked is None:
            return {"kind": "help", "text": "帮我选的用法：发“帮我选 火锅 烧烤 米粉”，我就帮你选一个。"}
        return {"kind": "pick", "result": picked, "options": rest}
    if t in ("今天吃什么", "吃什么", "中午吃什么", "晚上吃什么"):
        return {"kind": "eat", "result": what_to_eat()}
    if t in ("今日运势", "今天运势", "运势"):
        return {"kind": "fortune", "result": today_fortune(sender_id)}
    if t in ("讲个冷笑话", "冷笑话", "讲个笑话"):
        return {"kind": "joke", "result": cold_joke()}
    if t in ("夸夸我", "夸我"):
        return {"kind": "compliment", "result": compliment()}
    if t in ("早安", "早上好"):
        return {"kind": "greeting", "result": "早安，今天也要慢慢来，别急。"}
    if t in ("晚安",):
        return {"kind": "greeting", "result": "晚安，早点睡，明天见。"}
    if t.startswith("天气"):
        city = t[len("天气"):].strip(" ：:，,") or "南宁"
        return {"kind": "lookup", "type": "weather", "city": city}
    if t.startswith("查词") or t.startswith("查单词"):
        word = re.sub(r"^查(单词|词)\s*", "", t).strip()
        if not word:
            return {"kind": "help", "text": "查词用法：发“查词 crush”，我就查这个词的意思和例句。"}
        return {"kind": "lookup", "type": "word", "word": word}
    if t.startswith("翻译"):
        rest = t[len("翻译"):].strip(" ：:，,")
        if not rest:
            return {"kind": "help", "text": "翻译用法：发“翻译 hello”，我就翻给你。"}
        return {"kind": "lookup", "type": "translate", "text": rest}
    # --- 持续开发第 1 批（2026-12-07）：倒计时 / 每日一句 / 猜拳 ---
    if t.startswith("倒计时"):
        rest = t[len("倒计时"):].strip(" ：:，,")
        if not rest:
            return {"kind": "help", "text": "倒计时用法：发“倒计时 2026-12-25”或“倒计时 元旦”，我就告诉你还有几天。"}
        days = countdown_days(rest)
        if days is None:
            return {"kind": "help", "text": "倒计时没看懂日期，发“倒计时 2026-12-25”这样的日期就行。"}
        return {"kind": "countdown", "target": rest, "days": days}
    if t in ("每日一句", "每天一句", "今日一句"):
        return {"kind": "daily_sentence", "result": daily_sentence()}
    if t.startswith("石头剪刀布") or t.startswith("猜拳"):
        rest = t.replace("石头剪刀布", "").replace("猜拳", "").strip(" ：:，,")
        if rest not in ("石头", "剪刀", "布"):
            return {"kind": "help", "text": "猜拳用法：发“石头剪刀布 石头”，我就跟你出一局。"}
        return {"kind": "rps", **play_rps(rest)}
    # --- 持续开发第 2 批：成语接龙 / 猜谜 / 健康小贴士 ---
    if t.startswith("成语接龙"):
        rest = t[len("成语接龙"):].strip(" ：:，,")
        if not rest:
            return {"kind": "idiom_chain", "next": "一心一意",
                    "note": "我先出“一心一意”，你接一个以“意”开头的成语。"}
        return {"kind": "idiom_chain", **idiom_chain_reply(rest)}
    if t in ("猜谜", "猜个谜", "猜谜语"):
        q, _a = daily_riddle()
        return {"kind": "riddle", "question": q}
    if t.startswith("谜底"):
        ans = t[len("谜底"):].strip(" ：:，,")
        if not ans:
            return {"kind": "help", "text": "猜了谜就发“谜底 月亮”这样对答案。"}
        _q, correct = daily_riddle()
        return {"kind": "riddle_answer", "correct": ans == correct,
                "answer": correct if ans != correct else correct}
    if t in ("健康小贴士", "健康贴士", "养生小贴士"):
        return {"kind": "health_tip", "result": health_tip()}
    # --- 持续开发第 3 批：学习打卡 / 每日单词 / 历史上的今天 / 新闻 ---
    if t in ("学习打卡", "打卡"):
        if sender_role != "owner":
            return {"kind": "refused", "text": REFUSAL}
        streak, already = record_study_checkin(data_dir)
        return {"kind": "study_checkin", "streak": streak, "already": already}
    if t in ("每日单词", "单词打卡", "今日单词"):
        word, meaning, example = daily_word()
        return {"kind": "daily_word", "word": word, "meaning": meaning,
                "example": example}
    if t in ("历史上的今天", "今天历史"):
        return {"kind": "lookup", "type": "history_today"}
    if t in ("新闻", "今日新闻", "新闻摘要"):
        return {"kind": "lookup", "type": "news"}
    # --- 持续开发第 4 批：歌单推荐 / 生日提醒 / 穿衣建议 ---
    if t.startswith("推荐歌") or t.startswith("来首歌") or t == "歌单":
        mood = t.replace("推荐歌", "").replace("来首歌", "").replace("歌单", "").strip(" ：:，,")
        song = recommend_song(mood or None)
        if song is None:
            return {"kind": "help", "text": "歌单用法：发“推荐歌”随机推一首，或“推荐歌 开心”按心情推。只推荐歌名，不播放。"}
        return {"kind": "song", "song": song}
    if t in ("生日提醒", "今天谁生日", "谁生日"):
        if sender_role != "owner":
            return {"kind": "refused", "text": REFUSAL}
        return {"kind": "birthdays_today",
                "names": birthdays_today(data_dir)}
    if t.startswith("穿衣") or t.startswith("今天穿什么"):
        city = t.replace("穿衣", "").replace("今天穿什么", "").strip(" ：:，,") or "南宁"
        return {"kind": "lookup", "type": "weather_clothing", "city": city}
    # --- 持续开发第 5 批：待办提醒（落盘方案，见下节） ---
    if t.startswith("提醒我") or t in ("我的提醒", "提醒列表", "提醒清单"):
        if sender_role != "owner":
            return {"kind": "refused", "text": REFUSAL}
        if t in ("我的提醒", "提醒列表", "提醒清单"):
            return {"kind": "reminders", "items": list_reminders(data_dir)}
        rest = t[len("提醒我"):].strip(" ：:，,")
        if not rest:
            return {"kind": "help", "text": REMINDER_HELP}
        return add_reminder(rest, data_dir, sender_role="owner")
    if t.startswith("取消提醒"):
        if sender_role != "owner":
            return {"kind": "refused", "text": REFUSAL}
        query = t[len("取消提醒"):].strip(" ：:，,")
        if not query:
            return {"kind": "help", "text": "取消提醒用法：发“取消提醒 背单词”，或“取消提醒 1”（按列表里的序号）。"}
        return cancel_reminder(query, data_dir)
    # --- 持续开发第 7 批：猜数字 / 真心话 / 抛硬币 / 穿搭颜色 ---
    if t in ("猜数字", "猜个数") or re.match(r"^猜数字\s*\d+$", t):
        m = re.search(r"(\d+)", t)
        if m is None:
            return {"kind": "guess_number_start",
                    "note": "我想了一个 1 到 100 之间的数，发“猜 50”这样猜，我告诉你大了还是小了。"}
        guess = int(m.group(1))
        if not 1 <= guess <= 100:
            return {"kind": "help", "text": "猜数字在 1 到 100 之间，发“猜 50”这样猜。"}
        return {"kind": "guess_number", **guess_number(guess, sender_id)}
    if re.match(r"^猜\s+\d+$", t):
        guess = int(re.search(r"(\d+)", t).group(1))
        if not 1 <= guess <= 100:
            return {"kind": "help", "text": "猜数字在 1 到 100 之间，发“猜 50”这样猜。"}
        return {"kind": "guess_number", **guess_number(guess, sender_id)}
    if t in ("真心话", "来个真心话", "真心话问题"):
        return {"kind": "truth", "question": truth_question()}
    if t in ("抛硬币", "扔硬币", "抛个硬币"):
        return {"kind": "coin", "result": flip_coin()}
    if t in ("今日穿搭颜色", "穿搭颜色", "今天穿什么颜色"):
        return {"kind": "outfit_color", "result": outfit_color()}
    # --- 持续开发第 8 批：倒数日列表 / 番茄钟 / 喝水提醒 ---
    if t in ("倒数日", "我的倒数日", "倒数日列表"):
        if sender_role != "owner":
            return {"kind": "refused", "text": REFUSAL}
        return {"kind": "countdown_list",
                "items": list_countdown_days(data_dir)}
    if t in ("番茄钟", "番茄钟怎么用", "番茄工作法"):
        return {"kind": "pomodoro", "text": POMODORO_TEXT}
    if t in ("喝水提醒", "提醒喝水", "该喝水了"):
        return {"kind": "water", "text": water_reminder()}
    return None


# --- 持续开发第 1 批：倒计时 / 每日一句 / 猜拳 ---
# 全部本地算，不联网、不编数据、不碰主人资料，任何人都能用。
# 倒计时只认固定日期：YYYY-MM-DD、YYYY年M月D日、M月D日（当年已过
# 则算明年）；固定节日只收录日期不变的元旦（1月1日）和圣诞节
# （12月25日），春节等农历节日日期每年不同，桥不编、不猜。
COUNTDOWN_PRESETS = {"元旦": (1, 1), "圣诞节": (12, 25)}


def countdown_days(target, today=None):
    """Days from today to target. target: '2026-12-25', '2026年12月25日',
    '12月25日', or a preset name ('元旦'/'圣诞节'). Returns an int
    (0 = today, negative = already passed) or None if unparseable."""
    now = today or datetime.now(TZ).date()
    if isinstance(now, datetime):
        now = now.date()
    t = (target or "").strip()
    if t in COUNTDOWN_PRESETS:
        month, day = COUNTDOWN_PRESETS[t]
        year = now.year
        try:
            d = now.replace(year=year, month=month, day=day)
        except ValueError:
            return None
        if d < now:
            d = d.replace(year=year + 1)
        return (d - now).days
    m = re.match(r"^(\d{4})[-/年](\d{1,2})[-/月](\d{1,2})", t)
    if m:
        try:
            d = now.replace(year=int(m.group(1)), month=int(m.group(2)),
                            day=int(m.group(3)))
        except ValueError:
            return None
        return (d - now).days
    m = re.match(r"^(\d{1,2})[-/月](\d{1,2})", t)
    if m:
        try:
            d = now.replace(month=int(m.group(1)), day=int(m.group(2)))
        except ValueError:
            return None
        if d < now:
            try:
                d = d.replace(year=now.year + 1)
            except ValueError:
                return None
        return (d - now).days
    return None


DAILY_SENTENCES = [
    "慢慢来，别急，一天做一点就够了。",
    "先做最难的那一件，剩下的就顺了。",
    "今天也要好好吃饭，好好睡觉。",
    "别和别人比进度，和昨天的自己比就好。",
    "想不明白的时候，先去走一走。",
    "小事做好了，大事自然就来了。",
    "累了就歇一会儿，歇好了再继续。",
]


def daily_sentence(today=None):
    """One fixed sentence per day: same for everyone on the same day,
    so friends sharing it get the same line (no re-roll shopping)."""
    day = (today or datetime.now(TZ)).strftime("%Y-%m-%d")
    rng = _seeded_random(f"daily-sentence|{day}")
    return rng.choice(DAILY_SENTENCES)


RPS_CHOICES = ("石头", "剪刀", "布")
RPS_BEATS = {"石头": "剪刀", "剪刀": "布", "布": "石头"}


def play_rps(user_choice):
    """Rock-paper-scissors. Returns {"user": ..., "bot": ..., "result":
    "win"|"lose"|"draw"}. Pure local randomness; no state kept."""
    bot = random.choice(RPS_CHOICES)
    if user_choice == bot:
        result = "draw"
    elif RPS_BEATS[user_choice] == bot:
        result = "win"
    else:
        result = "lose"
    return {"user": user_choice, "bot": bot, "result": result}


# --- 持续开发第 2 批：成语接龙 / 猜谜 / 健康小贴士 ---
# 全部本地数据，不联网、不编造。成语只认本地词库里的，不认识就
# 老实说不认识，不接一个编出来的成语。猜谜每天固定一题（按日期
# 定），所以“谜底”能对上，不用在桥里存状态。
IDIOM_DICT = {
    # 只收真实成语；链到头（没下家）就老实说到头了，不编一个。
    "一心一意": "意气风发", "意气风发": "发愤图强", "发愤图强": "强人所难",
    "强人所难": "难能可贵", "心想事成": "成千上万", "成千上万": "万事如意",
    "万事如意": "意气风发", "开开心心": "心想事成",
}


def idiom_chain_reply(user_idiom):
    """成语接龙：用户出一个成语，返回下一个（本地词库）。
    user_idiom 不在词库 -> {"ok": False}，worker 回“这个成语我不
    认识，换一个试试”，绝不编一个。词库里没下家 -> ok False，
    说明这条链到头了。"""
    nxt = IDIOM_DICT.get((user_idiom or "").strip())
    if not nxt:
        return {"ok": False, "next": None,
                "note": "这个成语我不认识，或者它不在我的词库里，换一个常见的试试。"}
    return {"ok": True, "next": nxt,
            "note": f"你出了“{user_idiom}”，我接“{nxt}”，轮到你接“{nxt[-1]}”开头的了。"}


RIDDLES = [
    ("什么东西越洗越脏？", "水"),
    ("什么东西白天睡、晚上醒？", "蝙蝠"),
    ("什么人一年只工作一天？", "圣诞老人"),
    ("什么东西不用电也能发光？", "萤火虫"),
    ("什么东西天上有、地上无？", "云"),
]


def daily_riddle(today=None):
    """每天固定一个谜语（按日期定），返回 (谜面, 谜底)。
    同一天所有人拿到同一题，'谜底 X' 才能对得上。"""
    day = (today or datetime.now(TZ)).strftime("%Y-%m-%d")
    rng = _seeded_random(f"daily-riddle|{day}")
    return rng.choice(RIDDLES)


HEALTH_TIPS = [
    "久坐一小时就起来走一走，喝口水。",
    "睡前一小时少看手机，眼睛和脑子都歇一歇。",
    "吃饭别太快，细嚼慢咽，胃会舒服点。",
    "每天晒一会儿太阳，记得别晒太久。",
    "多喝水，别等渴了才想起来喝。",
    "脖子酸了就转一转，别一直低头。",
]


def health_tip(today=None):
    """每天一条健康小贴士（按日期定）。只是通用提醒，不是医疗
    建议，生病不舒服请去看医生，别只看贴士。"""
    day = (today or datetime.now(TZ)).strftime("%Y-%m-%d")
    rng = _seeded_random(f"health-tip|{day}")
    return rng.choice(HEALTH_TIPS)


# --- 持续开发第 3 批：学习打卡 / 每日单词 / 历史上的今天 / 新闻 ---
# 学习打卡是唯一碰主人资料的新功能：打卡日期只记在 data 目录的
# study_checkins.json 里，仅主人可写、仅主人可问；非主人问到就
# REFUSAL，不透露有没有打卡、打了几天。每日单词是本地小词库，
# 每天固定一个词；历史上的今天、新闻摘要交给 worker 联网查，
# 只给标题 + 链接，桥不编内容、不编日期。
DAILY_WORDS = [
    ("consistent", "adj. 一致的；持续的", "Be consistent with your plan."),
    ("approach", "n. 方法；接近 v. 接近", "Try a different approach."),
    ("plastic", "adj. 塑料的；可塑的", "Plastic can be reshaped when heated."),
    ("crush", "n. 暗恋；心动的人", "She has a crush on him."),
    ("focus", "v./n. 集中；焦点", "Focus on one thing at a time."),
    ("habit", "n. 习惯", "Good habits take time to build."),
    ("patient", "adj. 有耐心的；n. 病人", "Be patient with yourself."),
    # 第 6 批扩充：40 个 CET-4 常见词轮换。例句只用通用句式，
    # 不写任何需要查证的事实（人名、地名、数字、事件一律不进例句）。
    ("achieve", "v. 实现；达到", "Hard work helps you achieve your goals."),
    ("benefit", "n. 好处；v. 受益", "Reading brings many benefits."),
    ("challenge", "n. 挑战；v. 挑战", "Learning a new language is a challenge."),
    ("communicate", "v. 交流；沟通", "We communicate with each other every day."),
    ("confident", "adj. 自信的", "She feels confident about the exam."),
    ("decide", "v. 决定", "I need to decide what to do next."),
    ("develop", "v. 发展；开发", "Good habits develop slowly over time."),
    ("education", "n. 教育", "Education changes people's lives."),
    ("efficient", "adj. 高效的", "An efficient plan saves time."),
    ("environment", "n. 环境", "We should protect our environment."),
    ("experience", "n. 经验；经历", "Travel gives you new experience."),
    ("improve", "v. 提高；改善", "Practice helps you improve your English."),
    ("important", "adj. 重要的", "Sleep is important for your health."),
    ("influence", "v./n. 影响", "Friends can influence each other."),
    ("interest", "n. 兴趣；v. 使感兴趣", "I have a great interest in history."),
    ("knowledge", "n. 知识", "Knowledge comes from reading and practice."),
    ("language", "n. 语言", "English is a useful language to learn."),
    ("material", "n. 材料；adj. 物质的", "This book is good study material."),
    ("necessary", "adj. 必要的", "Sleep is necessary for good health."),
    ("opportunity", "n. 机会", "This is a good opportunity to learn."),
    ("particular", "adj. 特别的；特定的", "I like this particular song very much."),
    ("pressure", "n. 压力", "Too much pressure is bad for your health."),
    ("quality", "n. 质量；品质", "Good sleep improves the quality of your day."),
    ("receive", "v. 收到；接受", "I received a letter from my friend."),
    ("recognize", "v. 认出；认识到", "I recognize his voice at once."),
    ("resource", "n. 资源", "Time is our most valuable resource."),
    ("society", "n. 社会", "We live in a fast-changing society."),
    ("support", "v./n. 支持", "My friends support me when I feel tired."),
    ("technology", "n. 技术；科技", "Technology makes life easier in many ways."),
    ("various", "adj. 各种各样的", "There are various ways to learn English."),
    ("understand", "v. 理解；明白", "I understand what you mean."),
    ("value", "n. 价值；v. 重视", "I value our friendship very much."),
    ("traditional", "adj. 传统的", "The Spring Festival is a traditional holiday in China."),
]


def daily_word(today=None):
    """每天固定一个单词（按日期定），返回 (单词, 中文意思, 例句)。
    第 6 批后词库 40 个 CET-4 常见词轮换，学完一轮约 40 天才重复 --
    仍不是 CET-4 全量词库，别当成背单词的主力工具。"""
    day = (today or datetime.now(TZ)).strftime("%Y-%m-%d")
    rng = _seeded_random(f"daily-word|{day}")
    return rng.choice(DAILY_WORDS)


def _study_checkins_path(data_dir=None):
    return Path(_resolve_data_dir(data_dir)) / "study_checkins.json"


def _read_study_dates(data_dir=None):
    p = _study_checkins_path(data_dir)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return set()
    if not isinstance(data, list):
        return set()
    return {str(d) for d in data if isinstance(d, str)}


def _streak_from(dates, today):
    """Consecutive check-in days ending today (or yesterday if today
    not yet checked in -- 打卡后调用时 today 已在 dates 里)。"""
    import datetime as _dt
    streak = 0
    d = today
    while d.isoformat() in dates:
        streak += 1
        d -= _dt.timedelta(days=1)
    return streak


def record_study_checkin(data_dir=None, today=None):
    """Record today's study check-in (owner only -- caller must gate
    on sender_role; this function itself does NOT check the role).
    Returns (streak, already_checked_in_today). Same-day repeat
    does not double-count. File is written atomically, 0600."""
    import datetime as dt
    day = today or datetime.now(TZ).date()
    if isinstance(day, dt.datetime):
        day = day.date()
    dates = _read_study_dates(data_dir)
    already = day.isoformat() in dates
    dates.add(day.isoformat())
    p = _study_checkins_path(data_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f"{p.name}.tmp-{os.getpid()}-{threading.get_ident()}-{int(time.time() * 1000)}")
    try:
        tmp.write_text("", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.write_text(json.dumps(sorted(dates), ensure_ascii=False), encoding="utf-8")
        fd = os.open(tmp, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        tmp.replace(p)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return _streak_from(dates, day), already


# --- 持续开发第 4 批：歌单推荐 / 生日提醒 / 穿衣建议 ---
# 歌单只推荐歌名，不播放（桥没有音乐播放能力，别承诺能放歌）。
# 生日提醒只认主人手动写的 data/birthdays.json（{"名字": "MM-DD"}），
# 文件没有或格式不对就返回空，不编生日；仅主人可问。
# 穿衣建议交给 worker：先查天气，再按气温给建议，桥不编气温。
SONG_LIST = [
    ("晴天", "周杰伦", "想念"), ("稻香", "周杰伦", "治愈"),
    ("夜曲", "周杰伦", "安静"), ("有何不可", "许嵩", "想念"),
    ("孤勇者", "陈奕迅", "打气"), ("平凡之路", "朴树", "治愈"),
    ("起风了", "买辣椒也用券", "想念"), ("海阔天空", "Beyond", "打气"),
    ("童话", "光良", "想念"), ("后来", "刘若英", "想念"),
    ("夜空中最亮的星", "逃跑计划", "打气"), ("小幸运", "田馥甄", "治愈"),
]


def recommend_song(mood=None):
    """Recommend one song (title, artist). mood filters by tag
    ('开心'/'想念'/'治愈'/'打气'/'安静'); unknown mood -> None
    (worker says the usage, not a made-up song). No playback."""
    songs = SONG_LIST
    if mood:
        songs = [s for s in SONG_LIST if s[2] == mood]
        if not songs:
            return None
    return random.choice(songs)


def birthdays_today(data_dir=None, today=None):
    """Names whose birthday is today, from data/birthdays.json
    (owner-maintained, {"名字": "MM-DD"}). Missing/corrupt file
    -> [] (never invent a birthday)."""
    day = (today or datetime.now(TZ)).strftime("%m-%d")
    p = Path(_resolve_data_dir(data_dir)) / "birthdays.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    return sorted(n for n, d in data.items() if str(d).strip() == day)


# --- 持续开发第 5 批：待办提醒（落盘方案） ---
# 设计（先想清楚再写代码，安全是前提）：
# - 没有后台定时器：桥本身不会在到点那一刻自己醒来。提醒只存在
#   本地文件 data/reminders.json 里，worker 每次轮询（poll）时调
#   due_reminders() 看有没有到点的；worker 没跑，提醒就不会响。
#   这一点必须在回复里老实说，不假装“到点一定推”。
# - 只存本地：0600 权限、原子写盘（tmp + fsync + replace）、文件锁
#   防并发丢提醒；损坏的文件移走备份（.corrupt-时间戳），不静默清掉。
# - 仅主人：新增/查看/取消提醒一律 sender_role == "owner"，非主人
#   返回 REFUSAL，不透露主人有没有提醒、提醒了什么。
# - DND：到点时若在 23:00-07:00，不主动推，只攒进 07:30 摘要队列
#   （queue_for_digest）；worker 攒进摘要后才调 mark_reminders_sent()。
# - 防重发：每条提醒有唯一 id；发送时用 --key reminder-<id>，即使
#   worker 重试，上游账本（P21，7 天）也能去重。发送失败不要标记
#   已发送，下次轮询再试；标记已发送只在“已发出或已攒进摘要”之后。
# - 上限与校验：未发送的提醒最多 20 条，内容 1-200 字；到点时间
#   必须是未来 30 天内，过去的或超过 30 天的拒绝，不猜、不改。
# - 时间只认阿拉伯数字写法：相对（30分钟后/2小时后）、今天/明天/
#   后天 + 几点、YYYY-MM-DD HH:MM、MM-DD HH:MM、只写几点（今天，
#   已过则算明天）。中文数字（“八点”）、农历、含糊说法（“一会儿”）
#   一律不认，返回用法说明，不猜时间。
import uuid
from datetime import timedelta

REMINDER_FILE_NAME = "reminders.json"
REMINDER_MAX_ACTIVE = 20
REMINDER_MAX_TEXT_CHARS = 200
REMINDER_MAX_DAYS_AHEAD = 30
REMINDER_HELP = ("提醒用法：发“提醒我 明天8点 背单词”或“提醒我 30分钟后 "
                 "喝水”。只认“今天/明天/后天 + 几点”、日期+时间、"
                 "几分钟/几小时后这几种写法。提醒存在本地，到点时由"
                 "轮询检查后推送；23:00-07:00 只攒进早上 07:30 摘要，"
                 "不半夜推你。查列表发“我的提醒”，取消发“取消提醒 背单词”。")


def _reminders_path(data_dir=None):
    return Path(_resolve_data_dir(data_dir)) / REMINDER_FILE_NAME


def _atomic_write_json_0600(path, data):
    """Atomic JSON write: pid/thread/ms-unique tmp, 0600, fsync, replace.
    Same pattern as study check-ins / digest queue (B7-03/B7-04/E-10)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(f"{p.name}.tmp-{os.getpid()}-{threading.get_ident()}-{int(time.time() * 1000)}")
    try:
        tmp.write_text("", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        fd = os.open(tmp, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        tmp.replace(p)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _read_reminders(data_dir=None):
    """Read reminders.json. Missing -> []. Corrupt/non-list -> move the
    file aside (.corrupt-<ts>) and return [] (never silently destroy
    the owner's reminders, cf. D-12). Each item is validated on read:
    only dicts with a parseable ISO due and a text survive."""
    p = _reminders_path(data_dir)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except Exception:
        try:
            aside = p.with_name(f"{p.name}.corrupt-{int(time.time())}")
            p.replace(aside)
            try:
                os.chmod(aside, 0o600)
            except OSError:
                pass
            print(f"WARNING: reminders file corrupt, moved aside: {p}",
                  file=sys.stderr, flush=True)
        except OSError:
            pass
        return []
    if not isinstance(raw, list):
        return []
    out = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        try:
            due = datetime.fromisoformat(str(item.get("due") or ""))
        except ValueError:
            continue
        if due.tzinfo is None:
            due = due.replace(tzinfo=TZ)
        text = str(item.get("text") or "").strip()
        if not text:
            continue
        out.append({"id": str(item.get("id") or ""),
                    "text": text, "due": due,
                    "sent": bool(item.get("sent", False)),
                    "_format_version": 1})
    return out


def _write_reminders(items, data_dir=None):
    p = _reminders_path(data_dir)
    data = [{"id": it["id"], "text": it["text"],
             "due": it["due"].isoformat(), "sent": bool(it["sent"]),
             "_format_version": 1} for it in items]
    with _digest_lock(p.with_name(p.name + ".lock")):
        _atomic_write_json_0600(p, data)


def parse_reminder_time(rest, now=None):
    """Parse the time part of a reminder. Returns (due, text) or None.

    Accepted (Arabic digits only): '30分钟后 X' / '2小时后 X';
    '今天/明天/后天 8点 X' / '8:30 X'; '2026-12-08 08:00 X';
    '12-08 08:00 X' / '12月8日 8点 X'; bare '8点 X' (today, or
    tomorrow if already past). A date with no time defaults to 08:00.
    Rejects: past times, >30 days ahead, invalid dates, Chinese
    numerals, vague times ('一会儿')."""
    now = now or datetime.now(TZ)
    if now.tzinfo is None:
        now = now.replace(tzinfo=TZ)
    else:
        now = now.astimezone(TZ)
    t = (rest or "").strip()
    if not t:
        return None

    def _mk_date(year, month, day, hour, minute):
        try:
            return now.replace(year=year, month=month, day=day,
                               hour=hour, minute=minute, second=0,
                               microsecond=0)
        except ValueError:
            return None

    def _check(due, text):
        if due is None or not text:
            return None
        if due <= now or due > now + timedelta(days=REMINDER_MAX_DAYS_AHEAD):
            return None
        return due, text

    m = re.match(r"^(\d+)\s*分钟后\s*(.+)$", t)
    if m:
        return _check(now + timedelta(minutes=int(m.group(1))), m.group(2).strip())
    m = re.match(r"^(\d+)\s*小时后\s*(.+)$", t)
    if m:
        return _check(now + timedelta(hours=int(m.group(1))), m.group(2).strip())
    # Full date + time: 2026-12-08 08:00 / 2026年12月8日 8点
    m = re.match(r"^(\d{4})[-/年](\d{1,2})[-/月](\d{1,2})[日]?\s+(\d{1,2})(?:[:点时](\d{1,2})?)?[分]?\s*(.+)$", t)
    if m:
        due = _mk_date(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                       int(m.group(4)), int(m.group(5) or 0))
        return _check(due, m.group(6).strip())
    # Month-day + time: 12-08 08:00 / 12月8日 8点（当年已过算明年）
    m = re.match(r"^(\d{1,2})[-/月](\d{1,2})[日]?\s+(\d{1,2})(?:[:点时](\d{1,2})?)?[分]?\s*(.+)$", t)
    if m:
        due = _mk_date(now.year, int(m.group(1)), int(m.group(2)),
                       int(m.group(3)), int(m.group(4) or 0))
        if due is not None and due <= now:
            due = _mk_date(now.year + 1, int(m.group(1)), int(m.group(2)),
                           int(m.group(3)), int(m.group(4) or 0))
        return _check(due, m.group(5).strip())
    # 今天/明天/后天 + time
    m = re.match(r"^(今天|明天|后天)\s*(\d{1,2})(?:[:点时](\d{1,2})?)?[分]?\s*(.+)$", t)
    if m:
        day = {"今天": 0, "明天": 1, "后天": 2}[m.group(1)]
        base = (now + timedelta(days=day)).date()
        due = _mk_date(base.year, base.month, base.day,
                       int(m.group(2)), int(m.group(3) or 0))
        return _check(due, m.group(4).strip())
    # Bare time today (past -> tomorrow): 8点 X / 8:30 X
    m = re.match(r"^(\d{1,2})(?:[:点时](\d{1,2})?)?[分]?\s+(.+)$", t)
    if m:
        due = _mk_date(now.year, now.month, now.day,
                       int(m.group(1)), int(m.group(2) or 0))
        if due is not None and due <= now:
            due = due + timedelta(days=1)
        return _check(due, m.group(3).strip())
    return None


def add_reminder(rest, data_dir=None, sender_role="owner", now=None):
    """Add one reminder (owner only -- caller must gate on role; this
    function also refuses non-owners). Returns a dict:
    {"kind": "reminder_added", "id", "due", "text"} /
    {"kind": "refused"} / {"kind": "help"} / {"kind": "error", "text"}."""
    if sender_role != "owner":
        return {"kind": "refused", "text": REFUSAL}
    parsed = parse_reminder_time(rest, now)
    if parsed is None:
        return {"kind": "help", "text": REMINDER_HELP}
    due, text = parsed
    if len(text) > REMINDER_MAX_TEXT_CHARS:
        return {"kind": "error", "text": "提醒内容太长了，200 字以内就行。"}
    items = _read_reminders(data_dir)
    active = [it for it in items if not it["sent"]]
    if len(active) >= REMINDER_MAX_ACTIVE:
        return {"kind": "error", "text": "提醒太多了（最多 20 条没响的），先取消几条再加。"}
    rid = "r-" + uuid.uuid4().hex[:8]
    items.append({"id": rid, "text": text, "due": due, "sent": False,
                  "_format_version": 1})
    _write_reminders(items, data_dir)
    return {"kind": "reminder_added", "id": rid,
            "due": due.strftime("%m月%d日 %H:%M"), "text": text}


def list_reminders(data_dir=None, now=None):
    """Unsent reminders, soonest first. Returns a list of
    {"id": ..., "due": "MM月DD日 HH:MM", "text": ...}. Owner only --
    caller must gate on role."""
    items = sorted((it for it in _read_reminders(data_dir) if not it["sent"]),
                   key=lambda it: it["due"])
    return [{"id": it["id"], "due": it["due"].strftime("%m月%d日 %H:%M"),
             "text": it["text"]} for it in items]


def cancel_reminder(query, data_dir=None):
    """Cancel by id, by 1-based index in the sorted list, or by a
    unique text substring. Returns {"kind": "reminder_cancelled",
    "text"} / {"kind": "not_found"} / {"kind": "ambiguous", "matches"}."""
    items = _read_reminders(data_dir)
    active = sorted((it for it in items if not it["sent"]),
                    key=lambda it: it["due"])
    q = (query or "").strip()
    target = None
    for it in active:
        if it["id"] == q:
            target = it
            break
    if target is None and q.isdigit():
        idx = int(q) - 1
        if 0 <= idx < len(active):
            target = active[idx]
    if target is None:
        matches = [it for it in active if q in it["text"]]
        if len(matches) == 1:
            target = matches[0]
        elif len(matches) > 1:
            return {"kind": "ambiguous",
                    "matches": [it["text"] for it in matches]}
        else:
            return {"kind": "not_found", "query": q}
    items = [it for it in items if it["id"] != target["id"]]
    _write_reminders(items, data_dir)
    return {"kind": "reminder_cancelled", "text": target["text"]}


def due_reminders(data_dir=None, now=None):
    """Reminders due by now that have not been sent yet. Does NOT mark
    them sent -- the worker marks them only after actually sending
    (or queueing into the 07:30 digest during DND). Returns
    {"due_now": [...], "due_dnd": [...]} split by is_dnd_now(now);
    each item is {"id", "due", "text"} with due as 'MM月DD日 HH:MM'."""
    now = now or datetime.now(TZ)
    if now.tzinfo is None:
        now = now.replace(tzinfo=TZ)
    else:
        now = now.astimezone(TZ)
    dnd = is_dnd_now(now)
    out_now, out_dnd = [], []
    for it in _read_reminders(data_dir):
        if it["sent"] or it["due"] > now:
            continue
        entry = {"id": it["id"], "due": it["due"].strftime("%m月%d日 %H:%M"),
                 "text": it["text"]}
        (out_dnd if dnd else out_now).append(entry)
    return {"due_now": out_now, "due_dnd": out_dnd}


def mark_reminders_sent(ids, data_dir=None):
    """Mark reminders sent (only after the worker actually sent them
    or queued them into the digest). Returns how many were marked."""
    ids = set(ids or [])
    if not ids:
        return 0
    items = _read_reminders(data_dir)
    n = 0
    for it in items:
        if it["id"] in ids and not it["sent"]:
            it["sent"] = True
            n += 1
    if n:
        _write_reminders(items, data_dir)
    return n


# --- 持续开发第 7 批：猜数字 / 真心话 / 抛硬币 / 穿搭颜色 ---
# 全部本地算，不存主人资料。猜数字的答案按“发消息的人 + 当天”
# 定（_seeded_random），同一人同一天答案不变，不用在桥里存游戏
# 状态就能对“大了/小了”；不同人答案不同，互不干扰。sender_id
# 为空时所有人共用当天答案（接线时务必传真实 sender_id）。
# 真心话只出问题、不存答案、不追问；穿搭颜色只按日期定，不编天气。
TRUTH_QUESTIONS = [
    "最近让你最开心的一件小事是什么？",
    "如果明天不用上课/上班，你最想做什么？",
    "你最近单曲循环最多的一首歌是哪首？",
    "说一个你一直想学、但还没开始学的东西。",
    "你小时候最想长大后当什么？",
    "最近一次笑出声是因为什么？",
    "如果可以和任何人吃一顿饭，你想和谁吃？",
    "你手机里最近一张照片拍的是什么？",
]
OUTFIT_COLORS = ["米白", "浅蓝", "墨绿", "暖灰", "卡其", "藏青", "砖红", "淡粉"]


def guess_number_answer(sender_id="", today=None):
    """The hidden number for today (1-100), seeded by sender+day."""
    day = (today or datetime.now(TZ)).strftime("%Y-%m-%d")
    rng = _seeded_random(f"guess-number|{sender_id}|{day}")
    return rng.randint(1, 100)


def guess_number(guess, sender_id="", today=None):
    """Evaluate one guess. Returns {"guess", "result", "answer"}:
    result is 'correct' / 'higher' (answer is higher) / 'lower'.
    The answer is only revealed on a correct guess -- never leak it
    in a 'higher'/'lower' reply."""
    answer = guess_number_answer(sender_id, today)
    if guess == answer:
        return {"guess": guess, "result": "correct", "answer": answer}
    return {"guess": guess,
            "result": "higher" if guess < answer else "lower",
            "answer": None}


def truth_question():
    """One truth question (random each time). Only asks -- the bridge
    never stores or repeats anyone's answer."""
    return random.choice(TRUTH_QUESTIONS)


def flip_coin():
    """Coin flip: '正面' or '反面'. Pure local randomness."""
    return random.choice(("正面", "反面"))


def outfit_color(today=None):
    """Today's outfit colour, seeded by date (same for everyone that
    day). A colour suggestion only -- it does not look at the weather,
    so do not present it as weather-based advice."""
    day = (today or datetime.now(TZ)).strftime("%Y-%m-%d")
    rng = _seeded_random(f"outfit-color|{day}")
    return rng.choice(OUTFIT_COLORS)


# --- 持续开发第 8 批：倒数日列表 / 番茄钟 / 喝水提醒 ---
# 倒数日列表只认主人手动写的 data/countdown_days.json
# （{"期末考试": "2026-12-25", ...}），没文件或格式不对返回空，
# 不编日期；仅主人可问。番茄钟只给计时方法，桥没有后台计时器，
# 绝不假装“25 分钟后我会叫你”。喝水提醒只是被问到时回一句文案，
# 从不主动推送（没有喝水提醒的主动推送接线，也不要加）。
POMODORO_TEXT = ("番茄钟用法：专注 25 分钟，休息 5 分钟，算一个番茄；"
                  "做满 4 个番茄后长休息 15 到 30 分钟。手机上定个闹钟就行，"
                  "我这边没有后台计时，到点不会自动叫你。")
WATER_LINES = [
    "喝口水吧，起来走一走，别一直坐着。",
    "水杯空了就接满，别等渴了才想起来。",
    "喝口水，眼睛也离开屏幕歇一会儿。",
]


def list_countdown_days(data_dir=None, today=None):
    """Owner's countdown list from data/countdown_days.json
    (owner-maintained, {"事件名": "YYYY-MM-DD"}). Missing/corrupt
    file -> []. Invalid dates are skipped, never guessed. Returns
    [{"name", "date", "days"}] soonest first; days can be negative
    (already passed) -- the worker says so, it does not hide it."""
    p = Path(_resolve_data_dir(data_dir)) / "countdown_days.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    day = today or datetime.now(TZ).date()
    if isinstance(day, datetime):
        day = day.date()
    out = []
    for name, date_str in data.items():
        days = countdown_days(str(date_str), day)
        if days is None:
            continue
        out.append({"name": str(name), "date": str(date_str), "days": days})
    return sorted(out, key=lambda it: it["days"])


def water_reminder():
    """One water-reminder line. Reactive only: the worker returns it
    when the owner asks; there is no proactive water-reminder push."""
    return random.choice(WATER_LINES)


FUN_HELP = ("好玩实用的：掷骰子 / 帮我选 火锅 烧烤 / 今天吃什么 / "
            "今日运势 / 讲个冷笑话 / 夸夸我 / 天气 南宁 / 查词 crush / "
            "翻译 hello / 查梗 哈基米 / 发表情 开心 / "
            "倒计时 2026-12-25 / 每日一句 / 石头剪刀布 石头 / "
            "成语接龙 一心一意 / 猜谜 / 健康小贴士 / "
            "学习打卡 / 每日单词 / 历史上的今天 / 新闻 / "
            "推荐歌 / 生日提醒 / 穿衣 / "
            "提醒我 明天8点 背单词 / 我的提醒 / 取消提醒 背单词 / "
            "猜数字 / 真心话 / 抛硬币 / 今日穿搭颜色 / "
            "倒数日 / 番茄钟 / 喝水提醒")


def humanize_reply(text: str) -> list[str]:
    """Split a reply into human-like bubbles without dropping content.

    Returns [] for empty input (D-03): the old code returned ["收到"],
    which would send a fake acknowledgement when reply generation
    actually failed. An empty list means "send nothing, log the failure".
    Long content may exceed max_bubbles (D-04): content is preserved,
    bubbles are capped at max_bubble_chars instead of being merged
    into one giant third bubble.
    """
    if not HUMAN_CHAT:
        return [text] if (text or "").strip() else []
    if not (text or "").strip():
        return []
    # B7-06: the old substring check replaced the WHOLE reply with the
    # identity line whenever "是不是AI"/"你是AI" appeared anywhere --
    # e.g. a long answer to "你是不是AI做的PPT?" lost all its content.
    # Only a short message that IS an identity question gets the
    # identity answer; anything longer falls through to normal splitting.
    _t = (text or "").strip()
    if len(_t) <= 12 and ("是不是AI" in _t or "是不是 AI" in _t
                          or "你是AI" in _t or "你是 AI" in _t):
        return [IDENTITY_ANSWER]
    if "```" in text:
        # D-25 (fixed this round): a fenced code block used to be
        # returned whole, so a long block became one oversized bubble.
        # Split it by lines into chunks of at most max_bubble_chars,
        # each chunk re-wrapped in its own ``` fence with the same
        # language tag, so no chunk breaks the code and no chunk is
        # oversized. Non-code text around the block splits normally.
        return _split_with_code_blocks(text)
    sentences: list[str] = []
    for line in text.split("\n"):
        sentences.extend(_split_sentences(line))
    cleaned = []
    for p in sentences:
        for b in HUMAN_CHAT_STYLE["banned_phrases"]:
            if p.startswith(b):
                p = p[len(b):].lstrip("，,：:、 ")
        # D-02: stripping a whole sentence ("希望对你有帮助。") used to
        # leave its orphan "。" behind, producing "条件。。明天继续".
        if p and all(ch in "。！？.!?，,：:、；… " for ch in p):
            p = ""
        if p:
            cleaned.append(p)
    if not cleaned:
        return []
    # Greedy-merge short sentences so a reply is not one bubble per clause.
    # (D-02 residual: a banned phrase in the MIDDLE of a sentence still
    # survives -- removing mid-sentence words would break grammar.
    # Sentence splitting moves most of them to a part start, where the
    # strip above catches them, e.g. "……。希望对你有帮助。" becomes its
    # own sentence and is dropped.)
    merged = []
    for p in cleaned:
        if merged and len(merged[-1]) + len(p) < 60:
            # Restore the space a split consumed after ".": "e.g. 这样"
            # was re-joined as "e.g.这样". Chinese 。 never takes a space.
            sep = " " if re.search(r"[A-Za-z0-9.]$", merged[-1]) and re.match(r"[A-Za-z\u4e00-\u9fff]", p) else ""
            merged[-1] += sep + p
        else:
            merged.append(p)
    cap = HUMAN_CHAT_STYLE["max_bubble_chars"]
    parts: list[str] = []
    for p in merged:
        parts.extend(_split_long_part(p, cap))
    return parts


QUICK_COMMANDS = {
    "学习通进度": "未接通：先在主聊天直接问我，微信里这条指令还没接好",
    "东南亚": "未接通：先在主聊天直接问我，微信里这条指令还没接好",
    "查作业": "未接通：先在主聊天直接问我，微信里这条指令还没接好",
    "考试倒计时": "未接通：先在主聊天直接问我，微信里这条指令还没接好",
    "今日待办": "读 data/todo_today.txt（文件须由主聊天维护，带日期；过期不返回）",
    "天气": "未接通：先在主聊天直接问我；指令不支持带参数，写了城市名也没用",
    "提醒我": "已接通（第 5 批）：提醒我 明天8点 背单词；仅主人；落盘 data/reminders.json，轮询到点推送，DND 攒进 07:30 摘要",
    "状态": "未接通：先在主聊天直接问我",
    "帮助": "列出所有快捷指令",
    "订阅": "未接通：features 侧未接通；走上游 ilink.py subscribe，仅主人可用",
    "取消订阅": "未接通：features 侧未接通；走上游 ilink.py unsubscribe，仅主人可用",
    "安装更新": "未接通：features 侧未接通；走上游流程，仅主人可用，且须先人工对照 diff",
}


def is_dnd_now(now=None):
    now = (now or datetime.now(TZ))
    if now.tzinfo is not None:
        now = now.astimezone(TZ)  # F1-13
    if now.tzinfo is None:
        # B7-11: a naive datetime was used as-is, so on a server whose
        # local time is UTC the DND window shifted by 8 hours. Naive
        # input is interpreted as Asia/Shanghai wall-clock time.
        now = now.replace(tzinfo=TZ)
    else:
        # D-14: B7-11 only fixed naive input; an aware datetime in
        # another zone (e.g. 15:00 UTC = 23:00 Shanghai) was still
        # judged by its own hour. Convert to Shanghai first.
        now = now.astimezone(TZ)
    return now.hour >= DND_START_HOUR or now.hour < DND_END_HOUR


DIGEST_SECTION_MAX_CHARS = 1500


def _digest_greeting(now):
    # D-07: the greeting was hard-coded "早上好", so a mistimed cron
    # (wrong TZ, manual run) would say good morning in the afternoon.
    if now.hour < 11:
        return "早上好"
    if now.hour < 14:
        return "中午好"
    if now.hour < 18:
        return "下午好"
    return "晚上好"


def build_digest(sections, sender_role="other", queued=None, now=None):
    """07:30 digest, owner only. Empty string means do not send today.

    queued: texts drained from the DND queue (drain_digest_queue),
    appended as a "夜里攒下的" section. Each section body is capped
    at DIGEST_SECTION_MAX_CHARS (D-08): a 5000-char section used to
    go out as one giant message. The 1500 cap is our own choice --
    no send-text limit was found in the fetched upstream text.
    """
    if sender_role != "owner":
        return ""
    now = now or datetime.now(TZ)
    if now.tzinfo is not None:
        now = now.astimezone(TZ)  # F1-13/D2-22: UTC 15:00 is Shanghai 23:00, not 下午
    parts = []
    for section in DIGEST_SECTIONS:
        body = (sections or {}).get(section, "").strip()
        if len(body) > DIGEST_SECTION_MAX_CHARS:
            body = body[:DIGEST_SECTION_MAX_CHARS] + "……（只显示了前面一部分）"
        if body:
            parts.append(f"【{section}】\n{body}")
    queued = [q for q in (queued or []) if (q or "").strip()]
    if queued:
        parts.append("【夜里攒下的】\n" + "\n".join(q.strip() for q in queued))
    if not parts:
        return ""
    today = now.strftime("%m月%d日")
    return f"{today}{_digest_greeting(now)}\n\n" + "\n\n".join(parts)


def queue_for_digest(message, queue_file, sender_id="", role="owner"):
    """Persist a DND message to a file queue. Returns False outside DND.
    C-08: only the OWNER's DND items may be queued. The old code
    accepted any role, so a non-owner's late-night messages could be
    mixed into the owner's 07:30 digest (and, before B7-07, were never
    consumed at all). Non-owner items are not queued, full stop."""
    if not is_dnd_now():
        return False
    if role != "owner" or not sender_id:
        return False
    p = Path(queue_file)
    # E-13 residual: the whole read-append-write runs under the shared
    # file lock; without it a 07:30 consume and a late DND enqueue
    # could both read the same items and one side's write would drop
    # the other's (last-writer-wins on the queue file).
    with _digest_lock(p.with_name(p.name + ".lock")):
        items = []
        if p.exists():
            try:
                items = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                # D-12: a corrupt queue used to be silently reset to [],
                # destroying every queued DND message. Move the corrupt
                # file aside for inspection and start fresh instead.
                try:
                    aside = p.with_name(f"{p.name}.corrupt-{int(time.time())}")
                    p.replace(aside)
                    try:
                        os.chmod(aside, 0o600)
                    except OSError:
                        pass
                    print(f"WARNING: digest queue corrupt, moved aside: {p}",
                          file=sys.stderr, flush=True)
                except OSError:
                    pass
                items = []
        if not isinstance(items, list):
            items = []
        items.append({"to": sender_id, "role": role, "text": message,
                      "queued_at": datetime.now(TZ).isoformat(),
                      "_format_version": 1})  # E-28
        if len(items) > 100:
            # D-16: the 100-item cap used to drop the oldest items
            # silently. Say so on stderr; the queue itself still caps.
            print(f"WARNING: digest queue full ({len(items)} items), "
                  f"dropping oldest {len(items) - 100}",
                  file=sys.stderr, flush=True)
        items = items[-100:]
        # B7-03/B7-04: pid-unique tmp + 0600 (was fixed ".tmp", world-readable).
        # E-10 (residual): fsync before replace; drop the tmp on failure.
        # A-08: + thread id + ms, same-process threads must not share a tmp name.
        tmp = p.with_name(f"{p.name}.tmp-{os.getpid()}-{threading.get_ident()}-{int(time.time() * 1000)}")
        try:
            tmp.write_text("", encoding="utf-8")
            os.chmod(tmp, 0o600)
            tmp.write_text(json.dumps(items, ensure_ascii=False), encoding="utf-8")
            fd = os.open(tmp, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            tmp.replace(p)
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
    return True


def drain_digest_queue(queue_file, owner_id, max_age_hours=24):
    """C-08: the owner-validated consumer WIRING.md §2 promised but no
    code performed. Consumes the queue (B7-07) and returns only items
    that are (a) addressed to this owner_id, (b) marked role 'owner',
    (c) younger than max_age_hours. Anything else is dropped, never
    sent: a stale item must not surface in a later digest, and an
    item for someone else must never be pushed to the owner (or vice
    versa). Returns a list of message texts, oldest first."""
    now = datetime.now(TZ)
    out = []
    for item in consume_digest_queue(queue_file):
        if not isinstance(item, dict):
            continue
        if str(item.get("to") or "") != str(owner_id) or item.get("role") != "owner":
            continue
        try:
            queued_at = datetime.fromisoformat(str(item.get("queued_at") or ""))
            if queued_at.tzinfo is None:
                queued_at = queued_at.replace(tzinfo=TZ)
            age_hours = (now - queued_at).total_seconds() / 3600
        except ValueError:
            continue  # undated item: cannot prove it is fresh, drop it
        # A-10: the old check only rejected items that were too OLD;
        # a future-dated queued_at (clock skew, or a hand-edited queue
        # file) gave a negative age and sailed through the 24h window.
        if age_hours < 0 or age_hours > max_age_hours:
            continue
        if item.get("text"):
            out.append(str(item["text"]))
    return out


def consume_digest_queue(queue_file):
    """B7-07: atomically read + CLEAR the DND queue; returns the queued
    items. The 07:30 digest MUST call this after sending: without a
    consumer the queue was never emptied, so every later digest
    re-sent yesterday's DND messages. Returns [] when there is no queue
    file or it is corrupt (a corrupt queue is cleared, not re-read)."""
    p = Path(queue_file)
    # E-13 residual: consume (read + clear) and enqueue share one lock;
    # two overlapping 07:30 consumers would otherwise both read the
    # same items and send the digest twice.
    with _digest_lock(p.with_name(p.name + ".lock")):
        if not p.exists():
            return []
        try:
            items = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            # E-14 (fixed this round): a corrupt queue used to be
            # silently cleared, destroying every queued DND message
            # (the same class of bug as C-03). Move it aside for
            # inspection, like queue_for_digest() already does (D-12),
            # and return [] -- the digest goes out without last
            # night's items, which the worker must say in the digest
            # rather than pretend nothing was queued.
            try:
                aside = p.with_name(f"{p.name}.corrupt-{int(time.time())}")
                p.replace(aside)
                try:
                    os.chmod(aside, 0o600)
                except OSError:
                    pass
                print(f"WARNING: digest queue corrupt, moved aside: {p}",
                      file=sys.stderr, flush=True)
            except OSError:
                pass
            return []
        if not isinstance(items, list):
            items = []
        # A-08: + thread id + ms, same-process threads must not share a tmp name.
        tmp = p.with_name(f"{p.name}.tmp-{os.getpid()}-{threading.get_ident()}-{int(time.time() * 1000)}")
        try:
            tmp.write_text("", encoding="utf-8")
            os.chmod(tmp, 0o600)
            tmp.write_text("[]", encoding="utf-8")
            fd = os.open(tmp, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            tmp.replace(p)
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        return items


def _resolve_data_dir(data_dir=None) -> str:
    """E-26: one place for the data-dir default. Explicit argument
    wins; otherwise honour ILINK_DATA_DIR (the upstream override);
    otherwise ./data. The old "./data" default was resolved against
    each process's own cwd, so hook, cron and worker could each use
    a different todo/rate-limit file."""
    return data_dir or os.environ.get("ILINK_DATA_DIR", "./data")


def handle_quick_command(text, data_dir=None, sender_role="other"):
    """Quick commands. Default role is other (fail closed).
    C-06: the old code only matched the whole message exactly, so
    '天气 南宁' / '提醒我 明天8点 背单词' / '帮我订阅' fell through
    to None (plain chat) for everyone -- including non-owners, whose
    privileged request then reached the LLM instead of the role gate.
    Dispatch on the FIRST whitespace-separated token instead; the
    remainder is arguments, never a bypass."""
    data_dir = _resolve_data_dir(data_dir)
    cmd = (text or "").strip()
    first = cmd.split()[0] if cmd.split() else ""
    key = first if first in QUICK_COMMANDS else (cmd if cmd in QUICK_COMMANDS else None)
    if key is None:
        return None
    if sender_role != "owner":
        if key == "帮助":
            return "你可以直接跟我聊天。"
        return REFUSAL
    if key == "帮助":
        lines = ["快捷指令："] + [f"- {k}：{v}" for k, v in QUICK_COMMANDS.items()]
        lines.append("- 订阅 / 取消订阅 / 安装更新：走上游流程，仅主人可用，安装更新前先人工对照 diff")
        return "\n".join(lines)
    if key == "今日待办":
        # C-09: the file must carry today's date, or it is stale. The
        # old code returned the whole file whatever its date was, while
        # QUICK_COMMANDS promised '过期不返回' -- that promise was not
        # executed anywhere.
        try:
            with open(f"{data_dir}/todo_today.txt", encoding="utf-8") as f:
                raw = f.read(4001)
            todo = raw.strip()
            if len(raw) > 4000:
                todo = todo[:4000].rstrip() + "\n……（只显示了前面一部分）"
        except FileNotFoundError:
            return "今天的待办还没写"
        except OSError:
            # D-21: only FileNotFoundError was caught, so a todo file
            # that is a directory / unreadable raised out of the
            # handler and killed the whole hook round. Read at most
            # 4000 chars, so a runaway file cannot become one giant
            # message either.
            return "今天的待办还没读到，先在主聊天问我。"
        if not todo:
            return "今天的待办还没写"
        today = datetime.now(TZ)
        marks = {today.strftime("%m月%d日"), today.strftime("%Y-%m-%d"),
                 today.strftime("%m-%d"), today.strftime("%Y年%m月%d日"),
                 "今天", "今日", f"{today.month}月{today.day}日",
                 f"{today.year}-{today.month}-{today.day}"}  # F1-12
        if not any(m in todo for m in marks):
            return "今天的待办还没写（文件里的待办不是今天的）"
        return todo
    if key == "提醒我":
        # 第 5 批已接通：handle_fun_command 之前已检查过提醒命令，
        # 这里是直接调 handle_quick_command 时的兜底，走同一份逻辑。
        rest = cmd[len("提醒我"):].strip(" ：:，,")
        if not rest:
            return REMINDER_HELP
        r = add_reminder(rest, data_dir, sender_role="owner")
        if r["kind"] == "reminder_added":
            return f"记下了，{r['due']}提醒你：{r['text']}（到点时轮询推送；23:00-07:00 只攒进早上摘要）"
        return r.get("text", REMINDER_HELP)
    return f"“{key}”还没接通，先在主聊天直接问我。"


def load_digest_sections(path):
    """Read digest sections from a JSON file: {"学习": "...", "生活": "..."}.

    D-15: the 07:30 digest had no runnable trigger -- WIRING.md only
    showed pseudo-code with "...", and nobody defined where the
    sections text comes from. This file is the handoff: Muse writes it
    from the main chat (or the worker generates it), cron reads it.
    Missing file -> {} (empty digest, nothing sent). Corrupt file ->
    RuntimeError, so cron fails loudly instead of sending a stale digest.
    """
    p = Path(path)
    if not p.exists():
        return {}
    import time as _time
    if _time.time() - p.stat().st_mtime > 36 * 3600:
        raise RuntimeError("digest sections stale (>36h old) - refuse to send as today's digest (U4-02)")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        raise RuntimeError(f"digest sections file corrupt: {path}: {e}") from e
    if not isinstance(data, dict):
        raise RuntimeError(f"digest sections file is not an object: {path}")
    return {str(k): str(v) for k, v in data.items()}


def main(argv=None):
    """CLI for the 07:30 digest cron (D-15). Prints the digest text to
    stdout and exits 0 when there is something to send; exits 1 with
    no stdout when the digest is empty, so a cron `&&` chain does not
    send a blank message. --queue drains the DND queue into the digest
    (consume-on-build: if the later proactive send fails, retry from
    the printed text, do not re-drain). --clear-queue removes the queue
    file; run it only after a successful send."""
    ap = argparse.ArgumentParser(description="Build the 07:30 WeChat digest")
    ap.add_argument("--digest", default="data/digest_sections.json",
                    help="JSON file with 学习/生活 sections")
    ap.add_argument("--queue", default="",
                    help="digest_queue.json to drain into the digest")
    ap.add_argument("--owner", default="",
                    help="owner id (required with --queue)")
    ap.add_argument("--clear-queue", default="",
                    help="delete this digest queue file after a successful send")
    ap.add_argument("--list-stickers", default="",
                    help="list sticker names in <data_dir>/stickers/")
    ap.add_argument("--find-sticker", default="",
                    help="find a sticker by name/keyword (use with --data-dir)")
    ap.add_argument("--data-dir", default="",
                    help="data dir for sticker commands (default: ILINK_DATA_DIR or ./data)")
    args = ap.parse_args(argv)
    if args.list_stickers:
        for name in list_stickers(args.list_stickers):
            print(name)
        return 0
    if args.find_sticker:
        found = find_sticker(args.find_sticker, args.data_dir or None)
        if found is None:
            print(f"sticker not found: {args.find_sticker}", file=sys.stderr)
            return 1
        print(found)
        return 0
    if args.clear_queue:
        p = Path(args.clear_queue)
        if p.exists():
            p.unlink()
            print(f"CLEARED: {args.clear_queue}")
        else:
            print(f"no queue file: {args.clear_queue}", file=sys.stderr)
        return 0
    sections = load_digest_sections(args.digest)
    queued = None
    if args.queue:
        if not args.owner:
            print("--owner is required with --queue", file=sys.stderr)
            return 2
        queued = drain_digest_queue(args.queue, args.owner)
    digest = build_digest(sections, "owner", queued)
    if not digest:
        print("digest empty, nothing to send", file=sys.stderr)
        return 1
    print(digest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
