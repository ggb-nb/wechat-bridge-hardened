# CHANGELOG — wechat-ilink-muse-bridge 加固版

只记加固版自己的改动，不记上游发布。每次改动都写日期、改了什么、
为什么；不要只写“优化”“修复若干问题”。

## 开源清理（2026-12-07）：只保留技术与插件功能

按要求清理后重新开源：删掉个人聊天习惯与个人内容，只传技术和
技能插件功能。删/改：聊天风格规则（短句结论先行、禁语表、每条
≤300 字的风格参数已改为纯技术分段常量 MAX_BUBBLE_CHARS）、身份
回答、梗使用规则；“查进度 / 查资料 / 查任务 / 查状态”改为通用
占位指令名；“打卡”改为通用名；示例城市、示例提醒内容改为通用
示例；文档与测试中的个人角色示例改为通用角色。保留：全部技术
功能（游戏、打卡、单词、提醒、表情包、查梗 lookup、天气/查词/
翻译 lookup、权限隔离、DND、摘要、补丁 P1–P22、会话加密、限流、
审批）与测试。测试 133 通过，3 跳过。

## 持续开发新功能（2026-12-07，用户要求一直开发直到喊停）

只动 `features.py` + 测试，不动补丁、接线与权限隔离。详见 AUDIT.md 第十二节。

- 第 1 批：倒计时（真实日期 + 元旦/圣诞节固定节日）、每日一句（每天固定一句）、石头剪刀布。测试 112 → 117，全过。
- 第 2 批：成语接龙（本地真成语词库，不认识就老实说）、猜谜（每天固定一题，谜底可对）、健康小贴士（通用提醒，非医疗建议）。测试 117 → 120，全过。修正：词库初版误写“然然可可”“懈怠”两个非成语，已删除。
- 第 3 批：打卡（仅主人，`data/study_checkins.json`，连续天数）、每日单词（本地 7 词轮换）、历史上的今天、新闻摘要（均为 lookup，worker 联网查）。测试 120 → 123，全过。
- 第 4 批：歌单推荐（只推歌名不播放）、生日提醒（仅主人，`data/birthdays.json` 手动录入）、穿衣建议（lookup，worker 查天气后给）。测试 123 → 126，全过。
- 第 5 批：待办提醒落盘方案（仅主人，`data/reminders.json`，0600、原子写盘；轮询到点推送，DND 攒进 07:30 摘要；`--key reminder-<id>` 去重，发送失败不标记）。测试 126 → 128，全过。修正：测试初版对“8点吃饭”的期望写错（已过算明天，代码是对的），已改测试。
- 第 6 批：每日单词库 7 词扩到 40 个 CET-4 常见词轮换，例句只用通用句式、不写需查证的事实。测试 128 → 129，全过。
- 第 7 批：猜数字（按人+当天定答案，不存状态；猜错不泄露答案）、真心话（只出问题不存答案）、抛硬币、今日穿搭颜色（按日期定，不看天气）。测试 129 → 131，全过。
- 第 8 批：倒数日列表（仅主人，`data/countdown_days.json` 手动录入）、番茄钟（只给方法，无后台计时）、喝水提醒（被问到才回，从不主动推）。测试 131 → 133，全过。
- 跳过未做：查快递/订票（无对应连接器，不编接口）。待办提醒本轮已按安全落盘方案接通，不再是跳过项。
- 仍未安装、未运行、未登录、未扫码。

## 1.3.2.1-hardened（补齐 P20–P22，自检通过，2026-12-07）

接线复查发现补丁脚本只打到 P18，自检却要求 P1–P22，刚打完补丁的
文件自检必败。本轮补齐三条，`HARDENED_PATCHES` 同步为 `"P1-P22"`。

- P20：新增 `_NoCrossHostRedirect`，import 时装到 opener 上，覆盖
  全部 `urlopen()` 调用；跨域跳转抛错、同域放行（本地服务器实测）。
- P21：`SEND_LEDGER_TTL` 由 86400（1 天）改为 `7 * 86400`，与引用
  缓存 / 媒体保留期对齐，隔 24 小时以上重试不再换 client_id 重发。
- P22：版本通知不再推送 release notes 前 800 字原文，只发链接。
- 验证：/tmp 原版 v1.3.2 副本上补丁 22 条全部 PATCHED、0 SKIPPED，
  `py_compile` 通过，`verify_hardening.py` **VERIFY_OK（退出 0）**；
  全量测试 112 个，112 通过，3 跳过（无 cryptography）。
  详见 AUDIT.md 第十一节。

## 1.3.2.1-hardened（补漏洞专项，2026-12-07）

修上一轮最严重的 5 项（U4-01、X-01、X-04、D2-01、F5-01）+ 扫
第六、七、八节未修清单，见 AUDIT.md 第九节。测试 80 → 104 个
（带 cryptography 的 venv 里 104 通过；系统 Python 101 通过、3 跳过）。

- U4-01：新增 `verify_hardening.py` 运行时自检（VERSION、补丁标记、
  契约、hook、权限、ILINK_CLIENT、fcntl），没通过时停下、报警、
  给恢复方法；备份只留最新一份（`--prune-backups`），自检失败时
  拒绝清理。接进 WIRING.md §0 与 AGENTS-hardened.md。
- X-01：新增 `is_window_decision()`（订阅/安装更新的同意只认主人
  + 主人自己的窗口），`handle_for_role_with_windows()` 第二返回值
  改回“是决定”；测试发现并修掉真 bug：文档说主人窗口内裸“好”是
  决定，但 CONFIRM_WORDS 里没有“好”（新增 BARE_AFFIRMATIVE_WORDS）。
- X-04：`confirm_binding()` 改单文件原子写（只改 pending_bindings.json），
  不再写第二个确认文件；旧确认文件只读不写；新增清理函数。
- D2-01：新增 `EncryptedSessionStore` / `wire_session_store()` 与
  `patch_session_wiring.py`（P19，把上游 load/save_session 换成加密版）；
  WIRING.md 新增 §8：接线前不得删明文，接线 + is_wired() 确认后才删。
- F5-01：新增 `upgrade_porting.py` + `UPGRADE.md`（升级 8 步、版本号
  规则“上游 + .1”、P1–P22 逐条核对表）。
- 扫清单新修：RateLimiter 改滑动窗口（C-13 残留）；存储格式版本号
  `_format_version`（E-28）；`validate_send_path()` 发送文件守卫
  （R5-08）；代码块按行分段（D-25）；`voice_message_gate()` 语音
  关卡（C-19）；`touch_lease()` 租约续期（B7-12）；损坏摘要队列
  移到一旁备查（E-14 残留）；`cleanup_stale_lock()`（C-18）。
- 测试发现并修掉：旧加密测试用 `{"token": ...}` 被 U4-06 拒绝（从未
  跑过，一直被跳过）；两个新加密测试在无 cryptography 的机器上
  报错而非跳过（先 find_spec 再 import）。
- 文档过期修正：WIRING.md §6 与 AGENTS-hardened.md 更新节仍写
  VERSION=1.3.3，已改为 1.3.2.1。
- 仍未修：A-03、V01b/V13 残留、revoke 不完整、U4-08、迁移 TOCTOU、
  F1-09 残留等，见 AUDIT.md 第九节。

## 1.3.2.1-hardened（终极复查：5 遍检查 + 5 遍测试，2026-12-07）

5 个方面各 5 遍，共 25 遍。原始新发现 121 项，去重后约 103 项独立新问题，
总计 187 → 290 项，见 AUDIT.md 第八节。测试 70 → 80 个（79 通过，1 跳过）。
版本号由 1.3.3 改为 1.3.2.1（F1-01：纯 1.3.3 会与上游下个版本正面碰撞、
永久收不到更新；1.3.2.1 按前 3 段比较为 (1,3,2)，更新仍可见）。

- 审批 id 改随机（X-02）、批准一次性并可消费（X-03）、规范化命令（F1-04/X-16）。
- 摘要 36h 新鲜度校验（U4-02）、cron 改 mktemp 0600 + trap 删除（U4-03/D2-06）。
- 空会话拒绝保存、.enc 拒绝 symlink（U4-06/X-25）、RateLimiter 缺目录自动创建（R4h 新 bug）。
- build_digest UTC 时间转上海时区（F1-13/D2-22，测试发现旧修复落错函数）。
- 测试发现并修复 6 个回归/新 bug，见 tests/TEST-REPORT.md。
- 未修：U4-01、X-01、X-04、D2-01、F5-01 等，见 AUDIT.md 第八节。

## 1.3.3-hardened（A 组安全方面复查，2026-12-07）

A-01–A-12，见 AUDIT.md 第七节 A 组一节。修 10 项、未修 2 项
（A-03、A-12，均有原因与缓解）。

- 补丁 P18（A-01）：update-to 的 tag 字符白名单
  `[A-Za-z0-9._-]+`，否则 `UPDATE_FAILED:bad_tag`；
  `HARDENED_PATCHES` 改为 `"P1-P18"`。
- 密钥（A-04）：支持 `ILINK_SESSION_KEY_FILE`（0600 密钥文件，
  环境变量优先；权限过松打 WARNING）；密钥 strip + 解析失败包成
  RuntimeError；`.enc` 超 1MB 拒绝读。
- 绑定编号签发登记（E-18 前半部分落实）：新增
  `record_pending_binding()`（TTL 3600 秒）+ `confirm_binding()`
  只认登记过、未过期、未使用的编号；WIRING §4 已同步。
- 审批/窗口记录类型容错（A-02）：新增 `_as_int()` + 键过滤 +
  数值字段强制转换；坏类型记录按过期/失败关闭处理，不拖垮整批。
- 迁移与删除（A-05、A-06）：migrate 读前记 (mtime_ns, size)、
  删前复核；symlink 拒绝操作。
- 自检补漏（A-07）：补 `send_audit.jsonl` + `*.jsonl` 横扫 +
  media 文件抽查（前 5 个）。
- 并发（A-08、A-09、E-13 残留）：四处 tmp 名加线程 id + 毫秒；
  `_file_lock` 失败分支关 fd；摘要队列入队/消费共享 `_file_lock`。
- 摘要队列（A-10）：`drain_digest_queue` 要求
  `0 <= age_hours <= max_age_hours`，未来时间条目丢弃。
- 待办截断（A-11）：已由 D-21 实现（读上限 4000 字 + 标记），
  A 组复核确认，未另加第二重截断。
- 测试：新增 TestAFixes（8 个测试）；E 组测试的
  `HARDENED_PATCHES` 断言更新为 P1-P18；全套 70 个测试通过
  （1 个跳过：本机无 cryptography）。

## 1.3.3-hardened（D 组可用性与消息分段复查，2026-12-07）

D-01–D-26，见 AUDIT.md 第七节 D 组一节。修 24 项、未修 2 项。

- humanize_reply 重写分句：中文句号后无空格也能拆（D-01），禁语
  成句即删、不留孤儿标点（D-02），空回复返回 [] 不再假装“收到”
  （D-03），气泡上限 300 字、长内容可超 3 条（D-04）。
- 摘要：问候语按小时取（D-07），每段上限 1500 字（D-08），新增
  `features.py --digest/--queue/--clear-queue` CLI 与 WIRING §2
  可抄 cron 行（D-15），消费顺序定为唯一顺序（D-17）；队列损坏改
  移走保留、100 条上限打警告（D-12、D-16）。
- 角色门：隐私提问只拒绝、不记审批（D-09）；问机器人自身（“你叫
  什么”“你在哪”）豁免，放行聊天（D-10）。
- 语音/视频：新增 media_reply_for_inbound()/can_send()/
  media_failure_reply() 现成诚实回复，语音恒不外发（D-19）；身份
  问答的身份问句检测改为调用方处理（D-20 已移除）。
- 零碎：is_dnd_now 换算带时区时间（D-14）、今日待办接 OSError 与
  限 4000 字（D-21）、redact 的 \b 改前后向断言 + 15 位身份证日期
  校验（D-22）、纠正回路新增 append_correction()（D-26，仅主人），
  AGENTS-hardened 与 WIRING 补可用性指针与 typing 示例（D-23、D-24），
  README 功能区改写为诚实状态（D-18），订阅三指令文案与帮助自洽、
  WIRING 定上游优先路由（D-06），天气/提醒我文案去掉不存在的带参
  示例（D-05），限流提示 RATE_LIMIT_REPLY（D-13）。
- 未修：D-11 窗口函数第二返回值语义待明确；D-25 代码块分段会破坏格式。
- 测试：TestDFixes 18 个，全量 62 个通过（1 个跳过）。

## 1.3.3-hardened（E 组可维护与升级复查，2026-12-07）

E-01–E-30，见 AUDIT.md 第七节 E 组一节（B 组、C 组、E 组三节同为
第七节，并行复查各写一节）。修 21 项、部分修 5 项、未修 4 项。

- 补丁脚本 fail-closed 收紧：单条补丁要求锚点恰好出现 1 次
  （多一次也停）；hook 脚本同款；失败时不写盘、不留备份，
  原文件不动；写盘后重读校验，校验失败从备份恢复。
- 备份改为全部补丁在内存里成功后才建；hook 脚本失败不再留下一个
  挡住重试的备份。
- 版本标记：`VERSION = "1.3.3"` 不变，新增 `HARDENED_PATCHES = "P1-P17"`，
  写清打了哪一套补丁；版本 bump 的打印名由 `P1-version-bump`
  改为 `PV-version-bump`（P1 已是 hash 补丁，重名会混淆）。
- 补丁脚本运行时打印输入文件 sha256；拒绝时也打印，便于事后核对。
- 原子写收尾：tmp 文件先 chmod 0600 再写内容、fsync 后再 replace，
  失败时删 tmp；`session_crypto` 数据目录 chmod 失败时打警告，
  不再静默通过；权限自检改为显式清单 + `*.json` 通扫 + `*.tmp` 残留检查。
- 损坏文件处理收敛：`confirm_binding()` 损坏时抛错，不再静默清空；
  与审批文件（C-03）一致。摘要队列损坏时静默清空仍是
  `consume_digest_queue()` 的既定约定，本轮未改，见 E-14。
- 数据目录：`RateLimiter` 与 `handle_quick_command()` 的默认目录
  改为先读 `ILINK_DATA_DIR` 再回退 `./data`；部署仍以显式传参为准
  （WIRING.md §7）。
- 死配置清理：`features.ALLOWED_GROUPS` 删除（从来没人读）；
  `ACCESS_CONTROL` 字典标注为“仅文档，不参与鉴权”；
  快捷指令里订阅/取消订阅/安装更新的说明补上“未接通”。
- 文档：README 标题不再用 `1.3.3-hardened` 当版本号写；速览计数
  更新为 116 项；删掉只记第一轮 9 条的旧表，改为指到 AUDIT.md；
  拷贝清单补上 AGENTS-hardened.md / WIRING.md / CHANGELOG.md /
  tests/；制密钥方法统一为 `session_crypto.generate_key()`；
  WIRING.md §2 的摘要 cron 换成可运行的 `drain_digest_queue()`
  命令，§6 补 `AGENTS.md.new` 的对照步骤，新增 §7 数据目录规则；
  AGENTS-hardened.md 补会话密钥、摘要、纠正回路、hook 环境变量
  四节，并指到 WIRING.md。
- 测试：补丁脚本与新模块第一次有了测试（合成夹具，不跑上游代码）：
  apply 成功/失败/锚点重复、hook 成功/失败/已加固、session_crypto
  往返与迁移（cryptography 缺失时跳过）、ILINK_DATA_DIR、
  绑定确认损坏。测试总数 44 个（1 个跳过）。

未修（本轮）：PATCHES_ALL 无期望出现次数（E-16，需核对上游 raw
计数后才能钉死）；绑定编号签发与 corrections.md 写入仍是
worker 侧待设计（E-18）；JSON 存储无格式版本号（E-28，部署前
再定）；P17 锚点属于 bind 还是 login 未验证（E-29）。

注意：2026-12-07 当天有多个复查组并行改同一批文件，代码里
B7-02–B7-13、C-01–C-18 编号的改动是其他组同期落地的（如 P2/P6
改 hostname 校验、文件锁、摘要消费函数、审批损坏处理），E 组
没有重复认领这些改动；E-10/E-12/E-13/E-14/E-17 只记它们留下的残余部分。

## 1.3.3-hardened（五轮反复检查，2026-12-07）

- 新增补丁 P14–P17（filekey 改 secrets、二维码参数编码、
  媒体保留期 7 天、bind/login 秒数上限 300）。
- 补丁脚本 fail-closed：失败不写盘、备份不覆盖、版本号纯数字
  1.3.3 + HARDENED_BUILD。
- 新增 tests/test_hardened.py（8 个测试）、WIRING.md、
  AGENTS-hardened.md；角色隔离、限流、审批、摘要改为落盘。
- 计数更正：漏洞是 14 项不是 13 项；五轮新增独立问题 62 项，
  总计 86 项。见 AUDIT.md 第六节。

## 1.3.3-hardened（初版审计，2026-12-07 前）

- 补丁 P1–P13：更新 hash 必填、登录跳转白名单、数据目录与
  二维码权限、绑定窗口 300 秒、媒体后缀与地址白名单、验证码
  编码、api() 10MB 上限、secrets 随机数、引用缓存 7 天/2000 条、
  去重 5000 条、health 脱敏、媒体状态码校验。
- 新写 access_control.py / features.py / session_crypto.py /
  hook_hardening.py；AUDIT.md 前五节 24 项问题。

## 1.3.2.1-hardened（表情包功能，2026-12-07）

用户要求暂停安装，先加功能。第一项：表情包。
- features.py 新增表情包功能：`data/stickers/` 目录、按名字/关键词找、
  `发表情 <名字>` 快捷指令、发图走上游 `send-image`（图片 type 2）。
- 限制：无原生表情类型，付费/动态表情发不了；GIF 动效未验证；收到的
  表情包不自动入库；加表情手动放文件，仅主人操作。见 AUDIT.md 第十节。
- 测试 104 → 109 个，109 通过，3 跳过（无 cryptography）。
- 安装仍暂停。上一轮接线复查发现的阻断问题未修：刚打完补丁的
  ilink.py 跑 verify_hardening.py 会报 VERIFY_FAILED——
  apply_hardening.py 只打到 P18，但 verify 要求 P1–P22（含未实现的
  P20 跨域跳转、P21 账本 7 天、P22 摘要不推 release notes），
  P20–P22 在补丁脚本里不存在。装之前必须先补齐 P20–P22 或改自检，
  否则自检永远不通过。
