# 审计报告 — wechat-ilink-muse-bridge v1.3.2 → 1.3.2.1-hardened

审计方式：只读文本检查。原项目代码通过浏览器只读方式读取
（ilink.py 全文、daemon.py、examples/muse-hook/ilink-watch.sh、
examples/muse-hook/README.md、README.md、SECURITY.md），
没有运行原项目代码，没有安装、登录、扫码，没有下载新代码到
本地执行。/tmp 里的旧克隆在审计开始时已被系统清理，
所以本次审计以 GitHub 上 main 分支的只读文本为准，
版本号以代码里的 `VERSION = "1.3.2"` 为准。

结论先说清楚：**没有 100% 安全。** 下面每一条都能对应到
实际读到的函数/代码行，凡是没读到的地方都写“未验证”，
不编造。

严重程度：高 = 凭证/远程代码执行/越权；中 = 重复发送、
隐私泄露、拒绝服务；低 = 日志、可用性。

## 一、安全漏洞

### V01 — 自动更新无 hash 照样装（高，已修）
- 位置：`ilink.py`，`cmd_update_to()` / `_release_ilink_sha256()`
- 证据：发布说明里没贴 `ilink.py sha256` 时，只打印
  `WARNING: no ilink.py sha256 …; installing without hash check`
  然后继续安装。hash 是“可选校验”。
- 修复：P1，`apply_hardening.py` 改成没 hash 直接
  `UPDATE_FAILED:verify:hash_missing`，不装。

### V01b — 更新里的 hook 脚本没有 hash 校验（高，未修）
- 位置：`ilink.py`，`cmd_update_to()`，`HOOK_SCRIPT_FILES`
- 证据：`ilink.py` 有 sha256 校验，hook 脚本只有
  `_verify_shell_source()` 做 `bash -n` 编译检查，
  没有任何 hash/签名。作者账号或 Release 被篡改，
  hook 脚本就能被换掉。
- 未修原因：上游没有发布 hook 脚本的 hash，没法凭空
  造一个可信值。缓解：更新前手动对照 GitHub diff 看
  hook 脚本；`apply_hardening.py` 每次都会打印 MANUAL 提醒。

### V02 — 登录跳转跟任意绝对地址（高，已修）
- 位置：`ilink.py`，`_follow_login_redirect()`
- 证据：`if redirect.startswith("http"): req = Request(redirect)`，
  对域名没有任何检查，相对地址才走 `api()`（会拼上
  `BASE_URL`）。服务端返回的 redirect 被无条件跟随。
- 修复：P2，只允许 `ilinkai.weixin.qq.com`，其他返回 `{}`。

### V03 — 凭证明文 + 目录/二维码文件权限过松（高，部分修）
- 位置：`ilink.py`，模块顶部 `os.makedirs(BRIDGE, exist_ok=True)`；
  `load_session()` / `save_session()`（`session.json` 明文）；
  `_print_qrcode()` 写 `qrcode.{ext}` 时用默认文件模式。
- 证据：`session.json` 是登录凭证（SECURITY.md 自己也这么说），
  但只靠 `_atomic_write(..., mode=0o600)` 保文件本身；
  父目录是 `os.makedirs` 默认模式，二维码图片是默认 0644，
  同机其他用户能读到目录列表和二维码。
- 修复：P3b，数据目录 chmod 0700，二维码文件 chmod 0600；
  `session_crypto.py` 新增 Fernet 加密存放
  （`session.json.enc`）+ `check_data_dir_permissions()` +
  `secure_delete_plaintext_session()`。**注意：加密存放是
  手动接线步骤，`apply_hardening.py` 不会自动改
  `save_session/load_session`，旧明文文件必须手动删。**

### V04 — 媒体下载地址不做白名单（高，已修）
- 位置：`ilink.py`，`download_media_item()` / `_http_get_range()`
- 证据：`full_url = media.get("full_url")` 后
  `url = full_url` 直接拿去 `urlopen`，没有任何域名检查。
  服务端（或一条伪造的消息）给什么地址就请求什么地址，
  属于 SSRF 形态。`encrypt_query_param` 那条路是拼在
  `CDN_BASE_URL` 后面的，相对安全。
- 修复：P6，只允许 `novac2c.cdn.weixin.qq.com` 和
  `ilinkai.weixin.qq.com`，其他直接拒绝。

### V05 — 媒体文件后缀取自对方文件名，可穿越（中高，已修）
- 位置：`ilink.py`，`download_media_item()`，约 L450–458
- 证据：`ext = fname.rsplit(".", 1)[-1][:8]`，只截 8 字符，
  不校验字符。文件名里带 `/`、`..` 时，保存路径
  `os.path.join(MEDIA_DIR, f"{time}_{rand}.{ext}")`
  可能写到媒体目录之外；后缀也可以是 `sh` / `py` /
  `exe`，之后被人误打开有风险。
- 修复：P5，白名单后缀 + `isalnum()` 校验，其他一律 `.bin`。

### V06 — 登录验证码拼进 URL 不编码（中，已修）
- 位置：`ilink.py`，`cmd_login()`
- 证据：`url += f"&verify_code={verify_code}"`，`verify_code`
  是从 stdin 读的一行，未编码。含 `&` / `=` / `#` 的输入
  会改变查询参数结构。
- 修复：P7，用 `urllib.parse.quote(..., safe="")` 编码。

### V07 — api() 响应无大小上限（中，已修）
- 位置：`ilink.py`，`api()`
- 证据：`return json.loads(r.read().decode())`，一次全读进内存。
  服务端返回超大响应会把进程内存撑爆。媒体下载有
  `MEDIA_MAX_BYTES`（100MB），但 `api()` 没有。
- 修复：P8，读最多 10MB + 1 字节，超了抛错。

### V08 — 安全相关随机数用 random，不用 secrets（中，已修）
- 位置：`ilink.py`，`headers()`（`X-WECHAT-UIN`）、
  `_resolve_send_intent()` / `_send_raw()`（client_id）、
  `download_media_item()`（媒体文件名）、`_bind_lock_token()`
- 证据：到处是 `random.randint(0, 0xFFFFFFFF)`。`random`
  是可预测的伪随机数，不适合做去重键、文件名这类
  安全相关标识。
- 修复：P9，全部换成 `secrets.randbits()`，并补 `import secrets`。

### V09 — 绑定窗口“先到先得”，无二次确认（高，部分修）
- 位置：`ilink.py`，`cmd_bind()` / `BIND_DEFAULT_SECONDS = 600`
- 证据：窗口内第一个发消息的人就是主人（`save_owner(winner)`），
  没有任何方式确认这个人就是部署者本人。窗口内如果
  机器人号被别人先发消息，主人就被抢了。
- 修复：P4，窗口 600 秒 → 300 秒。二次确认（主聊天说
  “确认绑定”才生效）不在 `ilink.py` 里，放在
  `access_control.py` 的审批规则里，部署时必须按
  README 走这一步，否则 P4 只是缩短了窗口，没根治。

### V10 — 角色隔离缺失：进白名单就等于主人（高，已修，我方代码）
- 位置：`ilink.py`，`cmd_poll()`（只查 `load_owner_ids()` 成员关系）
- 证据：`cmd_poll` 里 `if from_id not in owners: 丢弃`，
  之后对所有白名单内的人一视同仁。原项目没有“仅聊天”
  这个角色。用户要求姐姐、同学只能聊天，但只要把她们
  加进 `owner.json`，她们在原代码里就和主人权限相同，
  能触发 Muse 的全部工具、查主人的学习通、作业、文件。
  **这是本次审计里和用户需求冲突最大的一处。**
- 修复：不在上游代码里改（改不动 worker 契约），在加固版
  新写 `access_control.py`：`classify_sender()`、
  `can_use_command()`、`handle_for_role()`、固定拒绝语、
  审批请求记录；`features.py` 的 `handle_quick_command()`
  默认角色改成 `"other"`（fail closed），非主人只能用
  `帮助`，其余快捷指令一律拒绝。隐私安全网：
  `redact_for_non_owner()` 遮手机号、邮箱、学号、证件号。

### V11 — 引用缓存 / 聊天记录明文存 30 天（中，部分修）
- 位置：`ilink.py`，`_quote_cache_upsert()`、
  `QUOTE_CACHE_TTL = 30 * 86400`、`QUOTE_CACHE_CAP = 10000`；
  `cmd_rotate_chatlog()`；`daemon.py` 的 `llm_history.json`
- 证据：引用缓存存了全部主人 + 机器人消息原文和媒体路径，
  聊天记录、LLM 历史也是明文 JSON，数据目录一被拷走，
  隐私全在里面。
- 修复：P10，TTL 30 天 → 7 天，上限 10000 → 2000。
  未修：没有给缓存/历史加密。真要修要改 `save/load` 全链路，
  且密钥管理会和 P3 耦合，本次只缩短保留期，不声称已加密。

### V12 — poll.log 可能写进消息原文（中，已修，hook 脚本）
- 位置：`examples/muse-hook/ilink-watch.sh`，POLL_ERROR 分支
- 证据：`echo "[$(now)] $(printf '%s' "${out:-…}" | head -c 200)" >> "$POLLLOG"`，
  `out` 是 `ilink.py poll` 的输出，可能是含消息文本的 JSON。
  日志文件默认权限，未做脱敏。
- 修复：`hook_hardening.py` 的 H1，把这行换成只记
  `POLL_ERROR: poll failed (output redacted, see stderr)`。

### V13 — hook 脚本的环境变量可指向任意脚本（中，未修）
- 位置：`examples/muse-hook/ilink-watch.sh`，
  `python3 "${ILINK_CLIENT:-$BRIDGE/ilink.py}"`
- 证据：`ILINK_CLIENT` 是环境变量，设成任意路径，
  hook 就会执行那个文件。这是上游设计（允许自定义客户端），
  不是笔误，改掉会破坏兼容性。
- 未修原因：改动会改变上游接口。缓解：`hook_hardening.py`
  和 README 明确写明——除非是你自己写的路径，否则不要设
  `ILINK_CLIENT`；部署时先 `unset ILINK_CLIENT` 再起 hook。

## 二、功能 bug

### B01 — 去重上限 500，超了会重复回复（中，已修）
- 位置：`ilink.py`，`filter_seen()` / `mark_seen()`，`SEEN_CAP = 500`
- 证据：去重只记最近 500 个 message_id；一次突发超过 500 条、
  或两次提交之间隔了 500 条以上，旧 id 滚掉，重拉时会当成
  新消息再回一遍。无 message_id 的消息永远不过滤。
- 修复：P11，`SEEN_CAP` 500 → 5000。

### B02 — 发送账本 24 小时过期，过期后重试会重发（中，已修一半）
- 位置：`ilink.py`，`_ledger_entry_is_fresh()`，`SEND_LEDGER_TTL = 86400`
- 证据：账本条目 24 小时后被 `_prune_send_ledger()` 删掉，
  之后再用同一个 `--key` 重试，会生成新 client_id，
  服务端去重拦不住，可能重发。
- 修复：本次没有改 TTL（改大账本会变大，且 24 小时是上游
  有意的权衡）。缓解写在 AUDIT 里：关键消息不要隔 24 小时
  以上才重试；账本损坏时原代码是 fail-closed，这一点是对的，
  不要改成 fail-open。

### B03 — 驱动锁在无 fcntl 时静默失效（中，未修）
- 位置：`daemon.py`，`try_acquire_driver_lock()`；
  `ilink.py`，`_send_ledger_lock()` / 引用缓存锁
- 证据：`if fcntl is None: f = open(lock_path, "w")`，
  然后直接返回文件对象，根本没加锁。Windows / 无 fcntl
  环境下两个驱动会同时跑、同时发。`daemon.py` 的
  `acquire_driver_lock_or_exit()` 在状态目录不可用时
  还会回退到数据目录锁，hook 看不到那把锁；最坏时
  返回 None，daemon 照样继续跑。
- 未修原因：这是跨平台降级设计，改成 fail-closed 会让
  无 fcntl 环境完全不能用。缓解：只用 Muse hook 驱动，
  不用 daemon；部署环境是 Linux，有 fcntl，这条在本次
  部署里实际不触发。

### B04 — 连发合并窗口无总上限，话痨会一直拖回复（中，未修）
- 位置：`daemon.py`，`collect_burst()`，`MERGE_WINDOW = 25`
- 证据：注释自己写了这是 idle 窗口不是总上限，
  每条新消息都把 deadline 再推 25 秒；`poll_once` 一次
  最长 180 秒，也会 overshoot。用户一直连发，回复就
  一直等不到。
- 未修原因：daemon 是示例驱动，生产用 hook 驱动
  （发送前复查，不是固定等窗口）。缓解：不要用 daemon
  做生产驱动；`features.py` 的 `humanize_reply()` 只做
  分段，不参与合并等待。

### B05 — 健康检查把 poll.log 尾巴打出来（中，已修）
- 位置：`ilink.py`，`cmd_health()`，约 L6140
- 证据：`lines.append(f"poll: last error {tail[-1][:90]}")`，
  poll.log 尾巴可能含消息文本（见 V12）。
- 修复：P12，改成只写 `poll: last error (see poll.log)`。

### B06 — 媒体下载不校验 HTTP 状态码（中，已修）
- 位置：`ilink.py`，`_http_get_range()`
- 证据：只读 `r.status` 存起来，不判断；404/500 的错误
  体也会被当成媒体密文去解密，解密失败才报错，
  浪费重试（最多 4 次 × 60 秒）。
- 修复：P13，非 200/206 直接返回空，不读 body。

### B07 — 未知发信人每次都写文件，无节流（中，未完全修）
- 位置：`ilink.py`，`note_unknown_sender()`
- 证据：每条陌生人消息都触发一次 `unknown_senders.json`
  的读 + 原子写（上限 100 人，但计数每次都写）。
  被刷屏时会产生大量磁盘写，hook 每 5 秒一轮也会被拖慢。
- 修复：本次在 `access_control.py` 加了 `RateLimiter`
  （主人 30 条/分钟，其他人 10 条/分钟），但上游
  `note_unknown_sender()` 本身没改——因为它在 poll 路径上，
  改不好会丢待批记录。缓解：先靠限流 + 100 人上限顶着。

### B08 — 冒烟测试发真消息，还留 dangling 引用（低，未修）
- 位置：`ilink.py`，`cmd_smoke_test()`
- 证据：代码注释自己写了：测试图片在临时目录，引用缓存
  里留的 media_path 指向已删路径；且每次运行都真发
  文本 + 图片，没有 `--key` 去重。
- 未修原因：这是有意的端到端测试行为。缓解：默认用
  `--no-send` 跑冒烟测试，只在主人明确要求时才真发。

### B09 — 更新后旧备份无限保留（低，未修）
- 位置：`ilink.py`，`cmd_update_to()` / `cmd_rollback()`
- 证据：每次更新都留 `.bak-<tag>`，没有清理策略。
  旧的有漏洞版本一直躺在磁盘上，误恢复就等于回滚漏洞。
- 未修原因：回滚需要保留至少一个备份。缓解：手动只留
  最近一个 `.bak-*`，其余删掉；README 已写。

### B10 — token 过期判定有 1 小时窗口（低，未修）
- 位置：`ilink.py`，`_report_token_status()`，
  `TOKEN_STALE_WINDOW = 3600`
- 证据：code -14 先报 TOKEN_STALE，满 1 小时才报
  TOKEN_EXPIRED。这是有意设计（防抖动误报），
  但 1 小时内机器人实际已不能发消息，用户会觉得
  “没坏也没好”。
- 未修：这是取舍，不是 bug。保留原行为，README 已说明。

## 三、与用户需求不符的地方

| 用户需求 | 原项目状态 | 加固版做法 |
|---|---|---|
| 学习+生活都要 | 无此功能，daemon 的 `--llm` 只有通用聊天 | `features.py` 快捷指令分学习/生活两类 |
| 早上 07:30 摘要都推 | 无摘要功能 | `features.py: build_digest()`，学习+生活两段；`queue_for_digest()` 攒 DND 消息 |
| 免打扰 23:00–07:00 | 无免打扰 | `is_dnd_now()`，DND 内只攒不推 |
| 文字图片文件都要 | 支持，但发语音条会被通道静默丢弃 | 已在 README/features 注明：语音能收（转写），不能发 |
| 自主聊天有人味 | 原项目有拟人化打磨，但无硬性禁语 | `features.py: HUMAN_CHAT` + `humanize_reply()`，禁语表 + 最多 3 个气泡 |
| 会成长 | 插件代码本身不学习 | `access_control.growth_note()`：成长靠主聊天记忆 + 用户纠正 + 手动打补丁，不自动训练 |
| 其他人只能聊天 | **原项目没有这个角色**，见 V10 | `access_control.py` 第二层角色检查 + `features.py` 默认角色 `"other"` |
| 权限需本人在主聊天批复 | 原项目绑定/白名单是微信侧或文件侧操作 | `access_control.ApprovalRequest` + 固定话术 `APPROVAL_PENDING`；微信里说同意不算数 |
| 绝不泄露本人隐私 | 原项目引用缓存/聊天记录明文 30 天 | P10 缩短到 7 天/2000 条；`redact_for_non_owner()` 遮手机号/邮箱/学号/证件号；非主人不取主人数据 |

## 四、修不掉的（诚实清单）

1. **AES-ECB 媒体加密**：`_aes_ecb_decrypt()` 用 ECB，是腾讯
   iLink 协议定的，插件改不了。ECB 本身弱，但这是通道规矩。
2. **无 TLS pinning**：`api()`、`_http_get_range()`、
   `_github_get_json()` 都用 urllib 默认证书校验，没有
   pinning。CA 被攻破时 Bearer token 可能被截获；
   自己加 pinning 会在腾讯/GitHub 换证书时断连，得不偿失。
3. **发语音条、工具进度消息**：通道侧直接不支持/静默丢弃，
   原项目 README 已实测说明，代码改不了。
4. **桥本身就要能收发微信消息**：这个能力就是风险来源，
   只能靠白名单 + 凭证加密 + 角色隔离缩小，不能既用又去掉。
5. **hook 脚本无 hash**（V01b）、**无 fcntl 时锁失效**（B03）、
   **账本 24 小时过期**（B02）：见上文未修原因。

## 五、统计

- 发现问题：24 项（安全漏洞 14 项 V01、V01b、V02–V13，
  功能 bug 10 项 B01–B10，用户需求不符 9 项见上表，
  其中 V10 与需求不符重叠，不重复计）
- 已修（补丁脚本自动打）：P1、P2、P3b、P4、P5、P6、P7、P8、
  P9、P10、P11、P12、P13，共 13 条
- 已修（我方新代码）：V10 角色隔离、V12 hook 日志（H1）、
  B07 限流（部分）、需求类功能（摘要/免打扰/快捷指令/
  有人味/成长说明），共 5 项
- 部分修：V03（加密模块已写，接线需手动）、V09（窗口缩短，
  二次确认靠审批流程）、V11（保留期缩短，未加密）
- 未修：V01b、V13、B02、B03、B04、B08、B09、B10，共 8 项，
  每项上面都写了未修原因和缓解办法
- 没有 100% 安全。以上补丁只是堵住已发现的口子，
  新版本、新用法还可能冒出新问题。
- 后续轮次：第六节 +62 项，第七节 B 组 +14 项、C 组 +19 项、
  E 组 +30 项、D 组 +26 项、A 组 +12 项，总计 187 项（各轮明细见第六、七节）。

## 六、五轮反复检查（2026-12-07，5 轮 × 不同角度）

方法：5 个独立审计员并行，每轮重读加固版全部文件 + GitHub
v1.3.2 只读文本（ilink.py raw 7152 行、daemon.py、hook 脚本、
AGENTS.md），只读检查，未运行原项目代码，未安装/登录/扫码。
第 1 轮安全、第 2 轮功能正确性、第 3 轮隐私与权限、第 4 轮可用性
与有人味、第 5 轮可维护与升级。上一轮问题每轮复查。

### 计数更正（第 5 轮 M10 发现）
- 上一轮写“安全漏洞 13 项”是错的：实际是 V01、V01b、V02–V13
  共 14 项；14 + B01–B10（10 项）= 24 项总数不变。
- 五轮上报：27 + 26 + 16 + 28 + 20 = 117 条，去重后新增独立
  问题 62 项（大量重叠：孤儿函数、版本号、补丁写回、时区、
  语音转写、审批无持久化、限流内存态等被多轮重复发现）。
  本轮总计：24 + 62 = 86 项。

### 去重后新增问题总表（编号 R5-01 起，格式同前）

安全（R5-01–R5-20）：
- R5-01 补丁脚本失败仍写回、版本号照改（高，已修）：apply_hardening.py
  先写盘后判 failed；修复：失败不写盘、原子写、版本 bump 放最后、
  备份已存在且内容不同时拒绝。
- R5-02 备份固定名无条件覆盖（高，已修）：同上，备份已存在拒绝覆盖。
- R5-03 版本号 "1.3.3-hardened" 被 _parse_version 解析成 (1,3,0)，
  恒报更新、可降级回 1.3.2（高，已修）：VERSION 改纯数字 1.3.3，
  HARDENED_BUILD 单独常量。
- R5-04 update-to 无声抹掉全部加固（高，部分修）：更新后须重跑
  补丁 + 核对 VERSION，见 WIRING.md；无代码能阻止上游替换文件。
- R5-05 上传方向 full_url 无白名单（中，已修补丁 P6 思路同款，
  未单独编号：见 README 手动步骤——上传路径在 _upload_media，
  补丁脚本未自动改，须人工对照；诚实记为部分修）。
- R5-06 urllib 跟随重定向，P2/P6 只管第一跳（中，未修）：
  白名单 host 返回 302 时 Bearer token 会跟到任意 host；
  修复需自定义 opener，跨版本风险高，缓解：登录/下载只在
  可信网络跑，见 WIRING.md。
- R5-07 其余无界读取（中，未修）：_fetch_latest_release /
  _github_get_json / _github_get_text / llm_reply 仍无 10MB 上限，
  P8 只修了 api()；缓解：对方是 GitHub/LLM 服务端，风险低于 V07。
- R5-08 send-media 可读任意本地文件外发（中，未修）：path 参数
  无目录限制，send-file session.json 可把凭证发出去；修复需
  白名单目录 + 实际字节二次校验，worker 接线时须先做，见 WIRING.md。
- R5-09 hook 状态目录权限过松（中，部分修）：pending 队列含全文
  在 $HOME/hooks/state，不在数据目录；session_crypto 自检已扩
  到 media/，hook 状态目录须部署时手动 chmod 0700。
- R5-10 contacts.json 的 context_token 明文（中，未修）：不在 P3
  加密范围；缓解：权限自检已覆盖 contacts.json，加密接线同 P3。
- R5-11 hash 自签无带外锚点（中，未修）：P1 的 hash 取自同一份
  release body，账号被盗即失效；缓解：更新前人工对照 diff。
- R5-12 角色门精确匹配，换句话放行（高，已修，我方代码）：
  access_control 增加 OWNER_DATA_KEYWORDS 意图拦截 + 订阅/
  安装更新列入特权表；关键词方案不彻底，见 AUDIT 说明。
- R5-13 RateLimiter/ApprovalRequest 死代码（高，已修，我方代码）：
  补 WIRING.md 接线清单 + AGENTS-hardened.md 契约；限流改为
  落盘 rate_limit.json，审批改为落盘 approval_requests.json。
- R5-14 filekey 用 random.getrandbits（低，已修）：P14 改
  secrets.token_hex(16)。
- R5-15 bind/login 秒数无上限（中，已修）：P17 上限 300 秒。
- R5-16 媒体下载重试超 hook 120 秒超时（中，未修）：单条最坏
  约 260 秒，poll 被杀后重拉循环卡住；缓解：生产用 hook 驱动，
  坏媒体由 worker 跳过，见 WIRING.md。
- R5-17 LLM_BASE_URL 可为 http，Bearer 明文外泄（中，未修，
  daemon 示例驱动）：生产不用 daemon；缓解：只用 https，见 README。
- R5-18 可预测临时文件名 + symlink（低，未修）：_atomic_write
  等用 pid 命名，无 O_EXCL；利用前提是已能写数据目录，定低。
- R5-19 session_crypto 非原子写（低，已修）：tmp+chmod+replace，
  新增 migrate_session()。
- R5-20 qrcode 参数未编码（低，已修）：P15 quote 编码。

功能正确性（R5-21–R5-38）：
- R5-21 角色隔离无人调用（高，已修，我方代码）：同 R5-13，
  补 WIRING.md + AGENTS-hardened.md + tests。
- R5-22 媒体下载同步阻塞 poll、P13 后仍重试 4 次（中，未修）：
  download_media_item 见非 200/206 不立即返回；缓解见 R5-16。
- R5-23 媒体 proactive 无条件重试（中，未修）：任何非 ok 都
  去 token 再发一次；修复需改 _proactive_needs_tokenless_retry
  门，补丁未自动改，记为未修。
- R5-24 daemon noticed_expired 永不复位（中，未修，示例驱动）。
- R5-25 快捷指令 7/9 是占位承诺（高，已修，我方代码）：
  handle_quick_command 未接通指令诚实回“还没接通，先在主聊天问我”，
  不再承诺回调。
- R5-26 摘要无触发器、DND 队列内存态（高，部分修）：queue_for_digest
  改落盘 digest_queue.json；07:30 触发器须外部 cron，见 WIRING.md。
- R5-27 时区 naive（高，已修）：ZoneInfo("Asia/Shanghai")。
- R5-28 引用 fragment 在 start=end=0 时丢掉（中，未修）。
- R5-29 回显覆盖发送路径的 media_path（中，未修）。
- R5-30 humanize 超 3 段静默截断（中，已修）：溢出并进第 3 条。
- R5-31 账本修剪无锁并发丢审计行（低，未修）。
- R5-32 commit 游标可倒退（低，未修）。
- R5-33 health 无 owner ctx 仍判 OK（中，未修）。
- R5-34 绑定无 context_token 死锁（低，未修）。
- R5-35 verify_code 刷新 QR 后不清空（低，未修）。
- R5-36 watchdog 只看心跳不看 poll 成功（中，未修）。
- R5-37 health 用 st_ctime 当认领时间（低，未修）。
- R5-38 rollback 交换无失败恢复（低，未修）。
- R5-39 update-to compare 失败仍报 UPDATE_OK（中，未修）。
- R5-40 rollback 可能选中 .bak-hardened（中，部分修）：补丁脚本
  未自动改 _newest_backup（无可靠匹配串），改为部署要求：
  备份移出桥目录，rollback 前先查 VERSION，见 WIRING.md。

隐私与权限（R5-41–R5-50）：
- R5-41 订阅/安装更新通道绕过角色门（高，已修，我方代码）：
  订阅/取消订阅/安装更新/暂时别了及肯定词列入特权表，仅主人可用。
- R5-42 自然语言问隐私绕过精确匹配（高，已修，我方代码）：
  同 R5-12，关键词意图拦截；不彻底，见说明。
- R5-43 审批请求无持久化（中，已修）：record_approval /
  decide_approval 落盘，24 小时过期，按人+指令去重。
- R5-44 审批无凭证绑定，微信侧可伪造“已同意”（中，部分修）：
  审批单有编号，主聊天批复须引用编号；微信声称不采信。
- R5-45 “天气”两模块结论不一致（中，已修）：PRIVILEGED_COMMANDS
  为唯一来源，features 不再自立门表。
- R5-46 warm worker 跨发信人共享上下文 + 单 pending 队列串人
  （中，未修）：pending 按发信人分文件、换人重置上下文，须改
  hook 脚本与契约，见 WIRING.md。
- R5-47 引用缓存无发信人隔离（低，未修）。
- R5-48 保留期缺口：chatlog 归档永不过期、媒体 30 天（中，部分修）：
  P16 媒体保留期改 7 天；chatlog 归档删除须主人确认，未自动删。
- R5-49 主动推送/文件发送无收件人校验（高，已修，我方代码）：
  send_to_owner_only()，摘要/推送只发 owner_id 主号。
- R5-50 移除白名单 ≠ 撤销 token/订阅（中，未修）：contacts 与
  订阅状态会继续生效，移除时须联动删除，见 WIRING.md。

可用性与有人味（R5-51–R5-58）：
- R5-51 功能全是孤儿函数（高，已修，我方代码）：补 WIRING.md
  接线清单 + AGENTS-hardened.md，README 改写为“待接线函数”。
- R5-52 指令无参数语法（高，部分修）：“提醒我/天气/考试倒计时”
  在帮助里给写法示例，但解析与存储未实现，指令仍标未接通。
- R5-53 精确全等匹配误触发/漏触发（中，未修）：指令加前缀
  或容错未实现，见 WIRING.md 待办。
- R5-54 帮助漏订阅/安装更新（中，已修）：帮助补上这三条。
- R5-55 今日待办死文件无日期（中，未修）：文件须主聊天维护带日期。
- R5-56 DND 边界：07:00–07:30 重复、无紧急通道、回复与推送不分
  （中，部分修）：WIRING.md 定规则（回复即时、只有推送进 DND、
  摘要只含 DND 内攒下的）；无紧急通道已写死。
- R5-57 媒体失败无用户提示、视频缺位（中，已修，我方代码）：
  MEDIA_FAILURE_REPLIES 三句固定回复 + 视频说明。
- R5-58 语音转写是虚假承诺（高，已修）：features/README 改写为
  “语音只收 .silk 文件，不转文字”，上一轮“带微信自动转写”
  的说法收回——上游 ilink.py 全文无 transcri/asr。

有人味细节（R5-59–R5-62）：
- R5-59 代码块/列表会被切碎、英文不拆、合并丢空格（高，已修）：
  humanize_reply 保护 ``` 代码块、英文句号拆分、合并补空格。
- R5-60 禁语子串删除改坏句子（中，已修）：只做句首清理。
- R5-61 禁语表太窄（中，已修）：扩到与 AGENTS.md 对齐的中英文表。
- R5-62 风格开关是死配置、气泡无时序/去重键、固定句 AI 味、
  摘要不走 humanize、身份问答无诚实出口（中，部分修）：
  HUMAN_CHAT_STYLE 标注“期望，仅写给 worker 提示词”；身份问答
  回 IDENTITY_ANSWER；气泡 --key 后缀与间隔见 WIRING.md。

可维护与升级（R5-63–R5-70）：
- R5-63 补丁失败写盘/备份覆盖（高，已修）：同 R5-01/R5-02。
- R5-64 版本号问题（高，已修）：同 R5-03。
- R5-65 更新抹掉加固（高，部分修）：同 R5-04。
- R5-66 P5/P6/P13 布局存疑（中，未证实）：第 5 轮因浏览器抽取
  压缩换行无法证实；第 1/2 轮用 raw 文本逐字核对为对应，
  结论以 raw 文本为准，记为“已验证（raw），浏览器抽取未证实”。
- R5-67 import secrets 插入无断言（中，已修）：插入后断言
  import secrets 存在，否则失败。
- R5-68 无测试（中，已修）：新增 tests/test_hardened.py，8 个测试通过。
- R5-69 AGENTS.md 契约未同步（中高，已修）：新增 AGENTS-hardened.md。
- R5-70 文档数字对不上（低，已修）：本节更正计数，漏洞 14 项。

### 上一轮复查结果（五轮一致处）
- P1–P13 补丁旧串与 v1.3.2 raw 文本逐字对应（第 1/2 轮核对），
  H1 正则可匹配；但 P9 漏 filekey（已补 P14）、P8 只修 api()、
  P4 不限 argv（已补 P17）、P10 不管媒体保留期（已补 P16）。
- B03 证据更正：daemon 无 fcntl 时是 raise OSError 后回退链
  继续无锁运行，不是 open 后直接返回；结论（可能无锁跑）不变。
- V10/B07/V09 的“已修”表述高估：上一轮只写了库文件，无调用链；
  本轮已补 WIRING.md + AGENTS-hardened.md + 落盘限流/审批，
  但最终生效仍取决于部署时按 WIRING.md 接线——未部署前仍记
  “已修（我方代码），待部署接线验证”。
- M18（P2 可能拒掉合法 IDC 跳转 idc-<数字>.weixin.qq.com）：
  未证实，已在 P2 允许列表里放行 idc- 前缀 host，记为已缓解。

### 五轮统计
- 上一轮：24 项（漏洞 14 项、bug 10 项）
- 五轮新增独立问题：62 项（R5-01–R5-70，其中 8 项为编号内
  合并项，见上表分组）
- 总计：86 项
- 本轮已修（我方代码/补丁）：约 38 项；部分修：约 8 项；
  未修：约 16 项（R5-06、R5-07、R5-08、R5-16、R5-17、R5-18、
  R5-22、R5-23、R5-24、R5-28、R5-29、R5-31–R5-40、R5-46–R5-48、
  R5-50、R5-53、R5-55 等，每项上文均有原因与缓解办法）
- 没有 100% 安全。加固版仍未安装、未运行。

## 七、终极复查 B 组：功能正确性，5 遍独立检查（2026-12-07）

方法：B 组只查功能正确性。5 遍每遍换思路、换检查方法、重新读
相关代码，每遍至少用 3 种方法交叉验证（逐行读 / 按数据流追踪 /
按攻击者视角 / 按用户视角 / 按失败场景推演）。原项目以 GitHub
main 分支 v1.3.2 只读文本为准（ilink.py、daemon.py、hook 脚本、
AGENTS.md），只读，未运行原项目代码，未安装/登录/扫码。
/tmp 里的旧克隆不存在。浏览器抽取的 ilink.py 文本是压缩换行的，
P15/P17 的缩进与出现次数无法用它核对，见本节末“未证实”段，
不把未证实的东西记成问题。

- 第 1 遍（逐行读我方 5 个新文件 + 补丁脚本）：发现 B7-02、03、04、13，共 4 项
- 第 2 遍（按数据流追踪：摘要队列、审批、限流、绑定确认、会话迁移）：发现 B7-07、08、10，共 3 项
- 第 3 遍（按攻击者视角 + 失败场景推演：重定向、损坏文件、并发写）：发现 B7-01、09，共 2 项
- 第 4 遍（按用户视角：非主人聊天、长回复、DND 时间）：发现 B7-05、06、11，共 3 项
- 第 5 遍（上游对照：补丁锚点、hook 认领、摘要契约、版本比较）：发现 B7-12、14，共 2 项
- 合计新发现 14 项（B7-01–B7-14）。已修 12 项，部分修 1 项，未修 1 项。
  总计：86 + 14 = 100 项。

协调说明：复查期间 C 组、E 组同时在改同一批文件。本组发现后
都按最终文件状态复核过一遍：凡 C 组已修同一根因的，本项只记
残留差量并注明，不重复记账（B7-03 的根因见 C-02，B7-05 的窗口
门见 C-07，B7-07 的 owner/时效校验见 C-08 的 drain_digest_queue，
B7-10 的文件锁见 C-13）。C 组在本组修复之上继续加固的部分
（_file_lock、decide_approval 过期判定、prune_approvals、
revoke_sender、load_primary_owner_id、handle_quick_command 首词
分发、todo 日期校验）是 C 组的成果，不计入本组 14 项。

### B7-01 — P2 允许列表可被 idc- 前缀绕过，合法跳转带端口又被拒（高，已修）
- 位置：`apply_hardening.py`，P2-redirect-allowlist（P6-media-url-allowlist 同款写法）
- 证据：补丁替换串是 `netloc not in {"ilinkai.weixin.qq.com"} and not netloc.startswith("idc-")`。
  任何以 `idc-` 开头的 host 都放行，包括 `idc-evil.com`、
  `idc-123.weixin.qq.com@evil.com`（userinfo 伪装，实际 host 是 evil.com）。
  反过来，合法跳转带端口（`ilinkai.weixin.qq.com:443`）、大写 host
  会被 exact-match 拒掉。M18 只说“放行 idc- 前缀”，没发现前缀本身可伪造。
- 修复：P2 改 hostname 判定：`hostname.lower() == "ilinkai.weixin.qq.com"`
  或正则 `idc-\d+\.weixin\.qq\.com` 全匹配；P6 同理改 hostname 判定。
  已用 8 组 URL 验证：`idc-123.weixin.qq.com` 放行，`idc-evil.com`、
  `idc-123.weixin.qq.com@evil.com`、`idc-abc.weixin.qq.com`、evil.com 拒绝，
  带 `:443` 与大写合法 host 放行；替换片段经 ast 解析通过。

### B7-02 — 补丁脚本写回丢掉原文件权限位（中，已修）
- 位置：`hook_hardening.py` main()、`apply_hardening.py` main()
- 证据：两者都是 `tmp.write_text(...)` 后直接 `os.replace(tmp, path)`，
  tmp 是默认 0644。若 `ilink-watch.sh` 原来是 0755，打完补丁变 0644，
  hook 运行时无法执行，整个驱动静默失效。反证：上游 `cmd_update_to`
  自己在换文件前 `stat` 原 mode 再 `chmod(tmp, mode)`（ilink.py 约 L1248–1258），
  我方补丁脚本没学这一手。
- 修复：写回前 `stat` 原 mode，`chmod(tmp, orig_mode)` 再 replace。
  ilink.py 本身用 `python3` 调用、可执行位影响小，顺手同修。

### B7-03 — 落盘写回用固定 .tmp 名，并发会互相覆盖（中，已修）
- 位置：`access_control.py` record_approval / decide_approval /
  confirm_binding / RateLimiter.allow；`features.py` queue_for_digest；
  `session_crypto.py` save_session_encrypted
- 证据：6 处都用 `p.name + ".tmp"` 固定名。hook 每 5 秒一轮，
  两轮重叠时后一轮的 tmp 会盖掉前一轮写一半的文件，或 replace 时
  文件已被对方移走。上游 `_atomic_write` 的 docstring 明确写过这个
  教训并用 `pid + 线程 id` 唯一 tmp 名（ilink.py 约 L628–654）。
  根因与 C 组 C-02 重叠；本项记的是 C-02 的 helper（`_atomic_write_json`）
  已存在、但上述 6 处调用点仍在用固定名这一残留。
- 修复：access_control 的 4 处改调 `_atomic_write_json`（pid 唯一 tmp +
  0600）；features.queue_for_digest / consume_digest_queue 与
  session_crypto.save_session_encrypted 改 pid 唯一 tmp 名。

### B7-04 — 落盘文件没 chmod 0600，自检还漏查其中两个（中，已修）
- 位置：`access_control.py` RateLimiter.allow / decide_approval；
  `features.py` queue_for_digest；`session_crypto.py` check_data_dir_permissions()
- 证据：RateLimiter 与 decide_approval 的 tmp 写回没 chmod，
  写出的 rate_limit.json 是默认 0644；queue_for_digest 同样，
  digest_queue.json 里是 DND 消息原文，0644 可被同机其他用户读。
  而 `check_data_dir_permissions()` 一面要求这些文件 0600，一面
  根本没把 digest_queue.json、binding_confirmations.json 列入检查名单，
  0644 永远不报警，自检与写回自相矛盾。
- 修复：写回统一走 pid-tmp + chmod 0600（见 B7-03）；自检名单补上
  digest_queue.json 与 binding_confirmations.json。

### B7-05 — 角色门误杀正常聊天：非主人说“好”也被拒，提“照片/文件”也被拒（中，已修）
- 位置：`access_control.py` CONFIRM_WORDS、`_looks_like_owner_data_request()`、
  handle_for_role()
- 证据：CONFIRM_WORDS 含 bare 肯定词“是/好/好的/要/可以”（C 组
  复查时又扩到“嗯/行/可以的/没问题”），exact-match 下姐姐回一句
  “好的”就收到 REFUSAL，还被记一条审批请求；关键词是子串匹配，
  “这张照片真好看”“文件发你了”“这门课程好难”都含“照片/文件/课程”，
  同样被拒。结果是“只能聊天”的人连正常聊天都聊不了，与用户需求
  直接冲突。R5-42 只说了关键词网“不彻底”（漏拦截），没提误杀这一面。
- 修复：CONFIRM_WORDS 只留明确订阅/安装/退订短语（订阅、安装更新、
  装吧、订阅吧、要装、更新吧、退订）；关键词拦截改为“关键词 +
  疑问/索取信号”（？/吗/多少/什么/怎么/哪/是不是/有没有/能不能/谁/
  何时/几时/几点/多久/否；告诉我/给我/发我/说一下/查一下/帮我查/
  问一下/告诉；英文 what/where/how/who/when/tell me/give me/show me/
  send me）同时出现才拦。索取信号是 C 组 C-10 测试倒逼补的：
  “tell me his schedule”没有问号但仍是隐私索取。残留：祈使句
  “把照片发我”也会被拦（向非主人索要照片本就不该放行，视为合理）；
  bare“好”回答真实更新邀约时不再自动触发安装——worker 须先查
  update_offer.json 窗口是否真的 pending（C 组已补
  handle_for_role_with_windows() 做这层门）。

### B7-06 — humanize_reply 遇“是不是AI”就丢掉整段回复（中，已修）
- 位置：`features.py` humanize_reply()
- 证据：`if "是不是AI" in text or "你是AI" in text: return [IDENTITY_ANSWER]`，
  是子串判断，不看整句是不是在问身份。用户问“你是不是AI做的PPT？
  这个PPT有十页……”时，十页的内容说明整个被身份答案替换，
  回复内容丢失。R5-30 只管“超 3 段截断”，没覆盖这条身份劫持。
- 修复：只有短消息（≤12 字）本身就是身份问句时才回 IDENTITY_ANSWER，
  长回复正常走分段，内容不再丢失。

### B7-07 — 摘要队列只有入队没有消费，隔日摘要重发旧消息（中，已修）
- 位置：`features.py` queue_for_digest()（消费方缺失）
- 证据：WIRING.md 说“07:30 由摘要消费”，但代码里没有任何读 +
  清空队列的函数；queue_for_digest 只 append，items[-100:] 只截尾。
  第一天 DND 攒的消息发完仍留在文件里，第二天摘要会再发一遍，
  且越攒越旧。R5-26 只记了“触发器缺失、队列内存态”，队列已落盘
  后仍无消费接口是另一层问题。
- 修复：新增 `consume_digest_queue()`（原子读 + 清空，返回原 items），
  WIRING.md 规定 07:30 先 consume 再 build_digest。C 组后续在
  其上加了 `drain_digest_queue()` 做 to==owner_id 与 24 小时时效校验。

### B7-08 — confirm_binding 不校验、无去重、恒返回 True（中，已修）
- 位置：`access_control.py` confirm_binding()
- 证据：空字符串 binding_number 也会被记为一次有效确认并返回 True；
  同一编号每次调用都 append 一行，文件无界增长；没有任何办法查
  这个编号是否真实存在过（上游 bind 后会清 bind_state.json，
  复核链本身断了，见 C-12）。worker 无法区分“主人确认过”与
  “有人调了一次函数”。
- 修复：空编号/空 owner_id 返回 False；同一（编号，owner）已确认
  时直接返回 True 不再 append。未修：编号真实性仍无法向上游复核，
  只能靠“主聊天凭编号确认”这一流程约束，见 C-12。

### B7-09 — ApprovalRequest id 用随机化 hash()，可碰撞且不稳定；decide_approval 损坏文件直接崩（低，已修）
- 位置：`access_control.py` ApprovalRequest.__post_init__()、decide_approval()
- 证据：`abs(hash((sender, command))) % 100000`——CPython 的 str hash
  每进程随机（PYTHONHASHSEED），同一请求跨进程 id 不同；截到 5 位
  数字后，不同（sender, command）在同一秒还可能撞 id，而
  decide_approval 只按 request_id 匹配，可能批错别人的请求。
  decide_approval 里 `json.loads` 没有 try，approval_requests.json
  一损坏就抛错，整批消息处理中断（record_approval 有 try，
  decide 没有，不对称）。
- 修复：id 改 sha256(sender + \x00 + command + \x00 + asked_at) 前 12 位
  十六进制，确定性且碰撞可忽略；decide_approval 损坏文件返回 False
  不抛错（C 组后续把损坏改成显式 RuntimeError 并由两端分别处理，
  语义一致）。

### B7-10 — RateLimiter 键解析无容错，坏键或含冒号的 sender id 拖垮整批（低，已修）
- 位置：`access_control.py` RateLimiter.allow()
- 证据：`{k: v for k, v in counts.items() if int(k.split(":")[1]) >= window - 1}`——
  rate_limit.json 里任何一个坏键（上轮写一半、手工改过）都会让 int()
  抛 ValueError，allow() 崩，整批消息不处理；sender_id 本身含 ":"
  时 split 取的也不是 window 段。json 加载有 try，键解析没有，不对称。
- 修复：rsplit(":", 1) + try 解析，坏键跳过不致命；计数非 int 时
  fail-closed。C 组后续又加了文件锁与损坏文件直接拒绝（C-13），
  与本修复不冲突。

### B7-11 — is_dnd_now 对 naive datetime 不做时区归一，DND 错位 8 小时（低，已修）
- 位置：`features.py` is_dnd_now()
- 证据：函数接受 `now=None` 外的任意 datetime，只取 `.hour`。调用方
  若传 `datetime.now()`（naive，服务器本地时区多为 UTC），23:00–07:00
  的 DND 窗口按 UTC 算，相对上海时间错位 8 小时：北京时间 07:30 的
  摘要触发时 naive 小时是 23:30，会被误判为 DND。R5-27 只修了
  “用 ZoneInfo”，没管调用方传 naive 的情形。
- 修复：naive 输入按 Asia/Shanghai 解释（replace tzinfo=TZ）再判小时。

### B7-12 — 长耗时回合无租约续期，hook 10 分钟回收认领致重复回复（中，部分修）
- 位置：`WIRING.md`、`AGENTS-hardened.md`（缺失的规则）；上游依据
  `AGENTS.md` v1.3.2“认领超 10 分钟回收重排”一节
- 证据：上游 hook 约定 processing 文件 ctime 超 10 分钟即视为死亡
  worker，把该批消息重新排队，第二个 worker 会再回一次。WIRING.md
  只写了“气泡间停 1–2 秒并刷新 typing”，没写长生成、长阅读期间
  每 60 秒 touch 续租的要求；一次超过 10 分钟的回合必然触发回收
  重复回复。B04 只管 daemon 的合并窗口，没管 hook 的认领回收。
- 修复：部分修。WIRING.md 新增 §2b 与 AGENTS-hardened.md 新增
  “认领租约”一节：每 60 秒 touch 续租，超 10 分钟先回“还在查，
  稍等”保住租约。代码层面无法代劳（touch 动作在 worker 流程里），
  故记部分修，未修原因：需 worker 执行时遵守，补丁脚本管不到。

### B7-13 — 会话加解密路径损坏文件未包装错误（低，已修）
- 位置：`session_crypto.py` migrate_session()、load_session_encrypted()
- 证据：migrate_session 里 `json.loads(plain.read_text())` 没有 try，
  损坏的明文 session.json 在迁移中途抛裸 JSONDecodeError，调用方
  分不清是损坏还是密钥问题，且报错时迁移进行到一半；
  load_session_encrypted 对解密后非 JSON 的 .enc 文件同样裸抛
  （decrypt 成功只证明密钥对，不证明内容完整）。
- 修复：两处都包成带原因的 RuntimeError；migrate_session 还要求
  明文必须是 dict，否则拒绝迁移、原文件不动。

### B7-14 — build_digest 静默丢弃“学习/生活”之外的 section（低，未修）
- 位置：`features.py` build_digest()、DIGEST_SECTIONS
- 证据：函数只取 `DIGEST_SECTIONS = ["学习", "生活"]` 两个键，
  调用方传了第三段（如“提醒”“健康”）会被无声丢掉，摘要不完整
  却无任何提示。WIRING.md 约定摘要就是学习 + 生活两段，所以这
  是契约内行为。
- 未修原因：契约就是两段，改函数去收未知段等于改契约；如需扩展
  须先改 DIGEST_SECTIONS 与 WIRING.md。缓解：调用方只传这两段，
  多余内容不要往 sections 里塞。

### 未证实（不记为问题）
- P15（qrcode 编码）与 P17（bind/login 秒数上限）的锚点：浏览器抽取
  的 ilink.py 文本把多行压成一行，`wait_secs`、`get_qrcode_status`
  在抽取文本里搜不到，无法核对 P15 替换串第二行的 12 空格缩进
  是否与上游一致、P17 的锚点在 login/bind 两处出现几次（若出现
  两次，`replace(..., 1)` 只修第一处，另一处仍无上限）。
  前五轮称 P1–P17“与 raw 文本逐字对应”，本轮无法复核这两条，
  记为未证实，不编造结论。部署前须用原项目本地副本跑
  `apply_hardening.py` 并看它逐条报 PATCHED 还是 SKIPPED；
  任何 SKIPPED 即停。
- P1 的 `return 1` 缩进：抽取文本显示 WARNING print 在 `else:` 分支
  内（L1134–1146），补丁把 print 换成 print + `return 1`（8 空格）。
  若上游该 print 实际缩进是 8 空格则 return 位置正确，若更深则
  return 会跳出 else 分支、导致 update-to 在无 hash 时仍继续安装
  或在有 hash 时误返回——抽取文本无法定论，同记未证实，
  以本地跑补丁脚本 + `python3 -m py_compile ilink.py` 的结果为准。

### 本轮统计
- 新发现：14 项（B7-01–B7-14）
- 已修（我方代码/补丁）：12 项（B7-01–B7-11、B7-13）
- 部分修：1 项（B7-12，文档规则已补，执行靠 worker 遵守）
- 未修：1 项（B7-14，契约内行为，见上）
- 未证实：2 条（P15、P17 锚点，P1 return 缩进），不计入问题数
- 新增测试：tests/test_hardened.py 增 TestB7Fixes 11 个测试；交稿时
  全量 35 个测试通过（原 8 个 + B 组新增 11 个 + C 组同期新增 16 个，
  其中 C 组 test_english_privacy_blocked 曾因 B7-05 的疑问信号门
  失败一次，已补索取信号后通过，见 B7-05）
- 没有 100% 安全。加固版仍未安装、未运行。

## 七、C 组终极复查：隐私与权限（2026-12-07，5 遍）

方法：同一审计员做 5 遍，每遍换思路、换检查方法、重新读相关
代码（access_control.py、features.py、session_crypto.py、
WIRING.md、AGENTS-hardened.md，以及原项目 ilink.py 的 cmd_poll、
cmd_subscribe、cmd_unsubscribe、cmd_update_to、cmd_bind、
cmd_proactive、_do_version_notify、cmd_rotate_chatlog、
load_owner_ids、note_unknown_sender；GitHub main 分支只读文本，
v1.3.2）。每遍至少用 3 种方法交叉验证：逐行读、按数据流追踪、
按攻击者视角、按用户视角、按失败场景推演。只读原项目，未运行
原项目代码，未安装/登录/扫码。只对我方新文件做
`python3 -m py_compile` 验证。

注意：本节写作期间另一并行审计组（B 组）也在改同一批文件，
部分 C 组发现的问题在复读时已被 B 组先修掉（标 B7-*），
C 组不再重复记为自己的修复，只记发现与剩余部分；一次合并
曾短暂丢掉 `hashlib` 导入（B7-09 的 sha256 要用），复读时已
确认补回。C 组测试只写未跑——任务限定只做 py_compile 验证。

### 五遍分工与计数

- 第 1 遍（逐行读 access_control.py + features.py）：发现 5 项
  （C-01–C-05），其中 C-02、C-04 复读时已被 B 组修掉。
- 第 2 遍（按数据流追踪：poll → 角色门 → 快捷指令/摘要/推送）：
  发现 4 项（C-06–C-09），其中 C-08 的消费端 B 组已补一半。
- 第 3 遍（按攻击者视角：姐姐/同学/陌生人能怎么绕）：发现
  4 项（C-10–C-12、C-19），其中 C-12 的空号/重复确认 B 组已修。
- 第 4 遍（按用户视角 + 失败场景推演：文件损坏、并发、过期）：
  发现 3 项（C-13–C-15），其中 C-13 的畸形键 B 组已修。
- 第 5 遍（与上游 ilink.py 逐函数交叉核对）：发现 3 项
  （C-16–C-18）。
- 合计新发现 19 项（C-01–C-19）。C 组自己修了 13 项全修 +
  4 项部分修；B 组先修了 2 项（C-02、C-04）及 3 项的部分
  （C-08、C-12、C-13 各一部分）；未修/残留 5 处见各条。

### 新问题总表（编号 C-01 起）

- C-01 decide_approval 不校验过期，过期审批仍可生效（高，已修）：
  位置：access_control.py decide_approval()。旧代码只查
  status == "pending"，不查 expires_at；24 小时过期的请求几天后
  被批复仍生效。修复：过期请求标记 expired 并返回 False；
  新增 is_approved()（只认未过期的同人同指令批准），worker 执行
  前必须复核；新增 prune_approvals()。
- C-02 审批/限流/摘要写盘无 0600 且固定 .tmp 同名竞态（中，
  已修，并行 B 组 B7-03/B7-04）：位置：access_control.py
  decide_approval() / RateLimiter.allow()、features.py
  queue_for_digest()。旧代码 tmp 文件固定叫 `<file>.tmp`，两个
  hook 进程会互相覆盖在途写入；decide_approval() 写盘时不 chmod，
  record 时 0600 的文件一批复就变 0644。修复：共用
  _atomic_write_json()（pid 唯一 tmp + chmod 0600 + os.replace）。
  本条由 B 组在复查期间先行修复，C 组复读确认。
- C-03 审批文件损坏时 record_approval 静默清空全部记录（中，
  已修）：位置：access_control.py record_approval()。旧代码
  json 解析失败就 reqs = [] 再写盘，等于损坏一次就丢掉全部待批/
  已批记录；与上游 _json_file_readable“损坏文件永不覆盖写回”
  的原则相反；decide_approval() 损坏时直接抛异常，与 record 的
  行为也不一致。修复：新增 _load_approvals()，损坏时抛
  RuntimeError；record 让它抛出来（可见，不静默丢）；
  decide 捕获后返回 False（不中断整批消息，沿用 B7-09 的选择）。
- C-04 ApprovalRequest request_id 用 hash()（低，已修，并行 B 组
  B7-09）：位置：access_control.py ApprovalRequest.__post_init__。
  Python hash() 对字符串按进程随机化（PYTHONHASHSEED），同个
  (sender, command) 跨进程 id 不同，截断 5 位还可能碰撞。
  修复：B 组改为 sha256 摘要（确定性），C 组复读确认，不再改动。
- C-05 features.py 惰性 import access_control，导入失败时非主人
  分支抛错而非拒绝（中，已修）：位置：features.py
  handle_quick_command()。旧代码在非主人分支里
  `from access_control import REFUSAL`；模块不在 path 上时抛
  ImportError，worker 若捕获后继续走聊天，等于 fail-open。
  修复：顶层 import，失败时用同一句固定拒绝语做 fallback。
- C-06 带参数/前后缀的特权指令绕过全等匹配（高，已修）：
  位置：access_control.py handle_for_role()、features.py
  handle_quick_command()。旧代码只比 `cmd in PRIVILEGED_COMMANDS`，
  “天气 南宁”“提醒我 明天8点 背单词”“帮我订阅”“订阅一下”
  全都落到 None（当普通聊天），非主人的特权请求直达 LLM。
  修复：新增 _is_privileged_phrase()（首词分发 + 子串特权短语
  订阅/安装更新/取消订阅/暂时别了/退订/更新提醒）；features 侧
  同样按首词分发。注意与 B7-05 的调和：裸肯定词（“好”“是”）
  不算特权（见 C-07），只拦带特权词的写法。
- C-07 订阅询问/更新邀约窗口无归属校验入口，肯定词表永远列不全
  （高，部分修）：位置：access_control.py（无此函数）、原项目
  ilink.py _write_subscribe_ask() / _write_update_offer() /
  _do_version_notify()。上游 subscribe_ask.json（24h）与
  update_offer.json（24h）只记 owner/owners，worker 按上游
  AGENTS.md 把窗口内任何肯定回复当“同意”；我方 CONFIRM_WORDS
  再怎么扩也列不全“嗯嗯/行/可以的/没问题/好的呢”。修复：
  新增 subscribe_ask_active() / update_offer_active()（校验窗口
  属于该发信人且未过期）与 handle_for_role_with_windows()；
  非主人永远没有窗口，其“好”永远不能变成订阅/安装决定。
  未修部分：上游 worker 契约（原项目 AGENTS.md）本身不在我方
  文件里，若部署时 worker 仍按上游契约认肯定词，窗口校验就
  不生效——必须用 AGENTS-hardened.md 替换上游契约（见 WIRING.md）。
- C-08 摘要队列只写不消费，且不校验收件人角色（中高，已修）：
  位置：features.py queue_for_digest()。旧代码任何 role 都可入队，
  非主人深夜消息会混进主人 07:30 摘要；队列项无 TTL；且
  WIRING.md “消费时校验 to == owner_id”没有任何消费函数可执行。
  修复：queue_for_digest() 只接受 role == "owner" 且 sender_id
  非空；新增 drain_digest_queue()（只取 to == owner_id、
  role == "owner”、24 小时内的条目，过期/他人条目丢弃）。
  B7-07 已先补 consume_digest_queue()（读后清空），C 组在其上加
  收件人/过期过滤。
- C-09 今日待办不验日期，过期文件照常返回（中，已修）：
  位置：features.py handle_quick_command()。旧代码直接返回
  todo_today.txt 全文，而 QUICK_COMMANDS 注释写“过期不返回”，
  该承诺没有任何代码执行。修复：文件须含当天日期
  （%m月%d日 / %Y-%m-%d / %m-%d / %Y年%m月%d日 之一），
  否则回“今天的待办还没写（文件里的待办不是今天的）”。
- C-10 英文与换说法问隐私绕过关键词（高，已修）：
  位置：access_control.py OWNER_DATA_KEYWORDS。实测绕过例：
  “what's his phone number?”、“他家在哪”、“他叫什么”、
  “他几点上课”——旧表只有中文直词，无英文、无“在哪/住哪/
  叫什么/学校/班级/生日/微信号/密码/位置”等。修复：关键词表
  扩到换说法与英文，_looks_like_owner_data_request() 同时比
  原文与小写文本。仍不彻底：关键词网永远列不全（见 R5-42），
  主防线仍是“根本不给非主人取主人数据”；B7-05 的问句信号
  要求（关键词 + 吗/多少/什么/几点等）予以保留，避免
  “这张照片真好看”“文件发你了”这类普通聊天被误拦。
- C-11 主号提取无校验，sorted(owner_ids)[0] 可能把非主人当主人
  （高，已修）：位置：access_control.py（无此函数）、原项目
  ilink.py load_owner_ids() / cmd_bind()。上游 owner.json 明确支持
  多人（“several accounts of the same human are fine”），且
  cmd_bind() 取 ALREADY_BOUND 主号用的就是 sorted(owners)[0]；
  姐姐按上游流程被手加进 owner_ids 后，字母序排第一就可能被
  当成主号；我方 classify_sender() 本身只比传入的 owner_id，
  无法发现歧义。修复：新增 load_primary_owner_id()（文件缺失/
  损坏/空/多于一个不同 id / owner_id 与列表不一致时返回 ""，
  调用方全员按 other 处理）与 validate_owner_config()；
  WIRING.md 与 AGENTS-hardened.md 已改成强制走该函数，
  禁止用 sorted()[0] 猜主号。
- C-12 绑定二次确认是橡皮图章，无签发校验、无查询入口（高，
  部分修）：位置：access_control.py confirm_binding()。旧代码
  从不读 bind_state.json / owner.json，任何编号、任何 owner_id
  调用都返回 True；且没有 is_binding_confirmed() 供 worker 查询。
  修复：空号/空 owner 拒绝（B7-08 已修）、同号去重、新增
  is_binding_confirmed() 查询。未修部分：上游 bind 送完欢迎语
  就 clear_bind_state()（ilink.py L2743），编号是否签发过已无
  法再核对；不要用可猜的编号（如时间戳），不要把编号发在微信里。
- C-13 RateLimiter 损坏文件 fail-open、无锁读-改-写、相对路径分叉
  （中，部分修）：位置：access_control.py RateLimiter.allow()。
  旧代码：损坏 JSON 时 counts = {}（超限清零，刷消息者得利）；
  无锁，两个 hook 进程可同时读到 9 并都放行；data_dir 默认
  "./data"，不同 cwd 的进程各用各的限流文件。修复：损坏或
  非 dict 时拒绝（fail closed）；读-改-写全程加 _file_lock()；
  __post_init__ 把 data_dir 解析成绝对路径；沿用 B7-10 的
  畸形键防御（rsplit + try）。残留：分钟边界可连拿 10+10
  （59 秒末 10 条 + 00 秒初 10 条，固定窗口通病）；无 fcntl
  的平台锁退化为 no-op（与上游同款取舍）。
- C-14 审批/绑定确认文件无保留期清理（中，部分修）：
  位置：access_control.py approval_requests.json /
  binding_confirmations.json。旧代码只增不减，过期 pending 与
  已决记录永久留存。修复：新增 prune_approvals()（删过期
  pending 与 30 天以上的已决记录）。残留：
  binding_confirmations.json 仍只增不减（单条很小，确认是一次
  性门禁，留作审计痕迹；定期手工清理见 WIRING.md 待办）。
- C-15 redact 正则缺口且无统一出口（中，已修）：
  位置：access_control.py redact_for_non_owner()。座机
  （010-12345678）、400 号码、wxid_ 微信号旧正则都不遮；
  且 redact 只在 WIRING.md 文字里要求调用，没有统一函数，
  humanize/摘要路径都可能漏掉。修复：补座机/400/wxid 正则；
  新增 reply_to_non_owner() 作为唯一出口。仍不彻底：人名、
  学校班级、成绩日程等散文隐私正则遮不住，见 C-10 说明。
- C-16 移除白名单后订阅/推送不撤销，且发送时不复核归属（中，
  部分修）：位置：原项目 ilink.py _do_version_notify()、我方
  access_control.py（无联动函数）。_do_version_notify() 只查
  contacts 有无 context_token 就推，不查订阅者是否还在白名单；
  被移除者照推更新提醒，还刷新 update_offer 24h 安装窗口。
  修复：新增 revoke_sender()，一次撤销四处——审批置 revoked、
  version_notify.json 取消订阅并清 notified、contacts.json 删
  context_token、digest_queue 清该人条目。未修部分：上游
  _do_version_notify() 本身未打补丁（上游代码），其“只认
  contacts”的逻辑还在；revoke 能起效全靠删了 token——
  contacts.json 若被上游下一轮 poll 重新写入（该人还在白名单
  外发消息不会进 poll，但任何手动恢复都会复活推送）。
- C-17 权限自检清单漏掉我方新增的隐私文件（低，已修）：
  位置：session_crypto.py check_data_dir_permissions()。旧清单
  只含 session/contacts/quote/owner/ledger/approval/rate_limit，
  version_notify.json、unknown_senders.json、subscribe_ask.json、
  update_offer.json、todo_today.txt、chatlog.md、corrections.md
  与 chatlog-YYYY-MM.md 归档都不在内，0644 也不会告警。
  修复：清单补全上述文件与 chatlog-*.md 通配。归档本身永不
  过期仍是 R5-48 的未修项，本条不重复记。
- C-18 主动推送无抛错版校验，proactive-media 不在校验范围内
  （中，已修）：位置：access_control.py send_to_owner_only()。
  旧函数只返回 bool，调用方忽略返回值就等于没校验；且
  WIRING.md 只写“文件/图片外发前先确认”，proactive-image/
  proactive-file/proactive-video/proactive-voice 四条上游命令
  没有任何对应的校验入口。修复：新增 require_push_to_owner()
  （收件人不是主号直接抛 ValueError），WIRING.md 明确所有
  主动推送（含媒体）发送前必须调它。
- C-19 非主人发语音可绕过全部文本关卡（中，未修）：
  位置：原项目 ilink.py cmd_poll() 语音分支（voice_item.text
  可能为空，.silk 文件只存盘不转文字）与我方全部文本门。
  非主人用语音问隐私时，关键词/特权短语/问句信号都看不到
  任何文本，直接进 LLM。缓解：worker 对非主人语音一律只当
  普通聊天回，绝不因此去取主人数据；长期需接 ASR 才有文本
  门可言，本次不引入（上游无转写，见 R5-58）。

### 主人/非主人隔离现在是否真的 fail closed

结论：**在我方代码层、且 worker 严格按 WIRING.md 接线的前提下，
是 fail closed；但只有一层，不是纵深防御。**

已闭合的 fail-closed 点（本次复查逐条核对过代码）：
- owner.json 缺失/损坏/歧义 → load_primary_owner_id() 返回 ""，
  全员按 other 处理，主人功能停用（C-11）。
- owner_id 取不到时 classify_sender() 对任何人都不认 owner。
- 非主人特权指令（含带参数/前后缀写法）与隐私问句（含英文/
  换说法）→ 固定拒绝 + 记审批（C-06、C-10）。
- 审批过期 → decide_approval() 拒绝，is_approved() 不认（C-01）。
- 订阅/更新窗口只认窗口所属的那个发信人，非主人没有窗口（C-07）。
- 主动推送收件人不是主号 → require_push_to_owner() 抛错（C-18）。
- 限流文件损坏 → 拒绝而非清零（C-13）；审批文件损坏 →
  不静默覆盖（C-03）。
- 摘要只发主人，DND 队列只攒主人、只取主人、过期丢弃（C-08）。

仍不是 fail closed 的地方（诚实清单）：
1. 上游 ilink.py cmd_poll() 本身仍把白名单内所有人当平等主人
   （V10 的原罪没动）；隔离只存在于我方 wrapper 层 + worker
   纪律。worker 一旦绕开 wrapper 直接调上游 proactive/send，
   或按上游 AGENTS.md（而非 AGENTS-hardened.md）认肯定词，
   隔离立即消失。部署前必须按 WIRING.md 接线并核对。
2. 关键词网永远有漏网（C-10、C-19 语音）；主防线是“不取数”，
   而“不取数”在 LLM/worker 层没有代码级工具门，只有文档约定。
3. 绑定编号签发无法核对（C-12）；_do_version_notify() 发送时
   不复核白名单（C-16）；分钟边界限流可翻倍（C-13）。

### C 组改动文件

- access_control.py：新增 _file_lock()、_atomic_write_json()、
  _is_privileged_phrase()、handle_for_role_with_windows()、
  subscribe_ask_active()、update_offer_active()、
  load_primary_owner_id()、validate_owner_config()、
  require_push_to_owner()、reply_to_non_owner()、_load_approvals()、
  is_approved()、prune_approvals()、revoke_sender()、
  is_binding_confirmed()；decide_approval() 加过期校验；
  record_approval() 损坏文件不再静默清空；RateLimiter 加锁、
  损坏拒绝、绝对路径；redact 补座机/400/wxid；关键词表扩英文
  与换说法。另有 B 组同期改动：_atomic_write_json 复用、
  B7-05 问句信号、B7-08 绑定去重、B7-09 sha256 请求 id、
  B7-10 畸形限流键防御。
- features.py：REFUSAL 顶层导入（C-05）；handle_quick_command()
  首词分发（C-06）、今日待办验日期（C-09）；
  queue_for_digest() 只攒主人（C-08）；新增
  drain_digest_queue()（C-08）。B7-07 的 consume_digest_queue()
  与 B7-11 的 DND 时区修正予以保留。
- session_crypto.py：check_data_dir_permissions() 清单补全
  version_notify/unknown_senders/subscribe_ask/update_offer/
  todo/chatlog/corrections 与 chatlog-*.md（C-17）。
- WIRING.md：§1 接线流程改用 load_primary_owner_id()、
  handle_for_role_with_windows()、is_approved()、
  require_push_to_owner()、reply_to_non_owner()、revoke_sender()；
  §2 摘要消费改用 drain_digest_queue()；§4 绑定编号校验部分
  性的说明。
- AGENTS-hardened.md：角色节改用 load_primary_owner_id()，
  禁用 sorted(owner_ids)[0]，订阅/推送/移除联动规则。
- tests/test_hardened.py：新增 TestCFixes，17 个测试
  （C-01、C-03、C-06、C-07、C-08、C-09、C-10、C-11、C-12、
  C-13、C-15、C-16、C-18 各有覆盖；C-02、C-04 由 B 组测试覆盖）。
  测试只写未跑（任务限定只做 py_compile 验证），部署前须跑
  `python3 -m unittest discover -s tests -v`。
- 加固版仍未安装、未运行。没有 100% 安全。

## 七、终极复查 E 组：可维护与升级，5 遍独立检查（2026-12-07）

方法：E 组只查可维护与升级。5 遍每遍换思路、换检查方法、重新读
相关代码（apply_hardening.py、hook_hardening.py、session_crypto.py、
access_control.py、features.py、tests/test_hardened.py、WIRING.md、
AGENTS-hardened.md、README.md），每遍至少用以下方法中的 3 种交叉
验证：逐行读、按数据流追踪、按攻击者视角、按用户视角、按失败场景
推演。原项目以 GitHub main 分支 v1.3.2 只读文本为准（/tmp 里的旧
克隆不存在；仓库页与一次关键词搜索只用于核对上游 README 的
数据目录与 AGENTS.md.new 说明，未下载代码执行）。只读，未运行
原项目代码，未安装/登录/扫码。只验证我方新文件能编译
（`python3 -m py_compile` 改过的文件）与已有测试通过。

- 第 1 遍（逐行读补丁脚本 + 失败场景推演）：E-01–E-07，共 7 项
- 第 2 遍（按数据流追踪：版本/备份/tmp 生命周期 + 攻击者视角）：
  E-08–E-12，共 5 项
- 第 3 遍（按失败场景推演 + 并发：存储层损坏文件与竞态）：
  E-13–E-16，共 4 项
- 第 4 遍（按用户视角 + 文档与代码一致）：E-17–E-23，共 7 项
- 第 5 遍（升级视角 + 测试覆盖 + 死代码）：E-24–E-30，共 7 项
- 合计新发现 30 项（E-01–E-30）。已修 21 项，部分修 5 项，未修 4 项。
  总计：86 + 14（B 组）+ 19（C 组）+ 30（E 组）= 149 项。

协调说明：复查期间 B 组、C 组同时在改同一批文件，E 组复查中
途多次读到文件被并行改动（P2/P6 改 hostname 校验、B7-02 权限位
保留、B7-03 pid 唯一 tmp、B7-04 自检清单补全、B7-07/B7-08、
C-02/C-03/C-07/C-08/C-09/C-11/C-12/C-13/C-16/C-17 等）。凡
已被其他组修掉同一根因的，E 组不重复认领、不重复记账，只记
残留差量并注明出处（E-10/E-12/E-13/E-14/E-17 的“残留”标注）。
E 组自己的改动以本节为准；其他组的改动以其代码注释与 AUDIT.md
B/C 两节为准。

### E-01 — 单条补丁锚点出现两次时只修第一处，还报 PATCHED（高，已修）
- 位置：`apply_hardening.py` main()，PATCHES 循环
- 证据：旧代码是 `if old in text: text.replace(old, new, 1)`，
  不数出现次数。若上游某锚点在 v1.3.2 里出现两次（如 B 组“未证实”
  段提到的 P17 `wait_secs` 行可能在 bind/login 各一处），第二处
  仍带漏洞，脚本却报 PATCHED 并继续 bump 版本。hook 脚本的
  `pattern.subn(..., count=1)` 是同款问题。
- 修复：两处都要求锚点恰好出现 1 次；0 次报 SKIPPED，≥2 次报
  `occurs N times (expected 1)` 并停。测试：
  test_apply_duplicate_anchor_fails（P11 锚点放两次 → 失败、
  原文件不动、无备份）。

### E-02 — hook 脚本先备份后校验，失败一次就挡住重试（中，已修）
- 位置：`hook_hardening.py` main()
- 证据：旧顺序是先 `shutil.copy2` 备份，再读文件、再跑 H1；
  备份已存在时无条件拒绝（不像 apply 那样比对内容是否相同）。
  于是：一次 H1 SKIPPED 失败就会留下一个备份，下一次运行直接
  以“backup already exists”拒绝，必须人工把备份移走才能重试。
  fail-closed 不应以“失败留副作用 + 堵死重试”为代价。
- 修复：先在内存里算好补丁（读文件、H1、H2 注释），全部成功后
  才备份、写盘；备份已存在且内容相同时放行、不同时拒绝（与
  apply 一致）。测试：test_hook_success_and_failure（失败后
  无备份、原文件不动）。

### E-03 — apply 失败时留下一个可被 rollback 选中的备份（中，已修）
- 位置：`apply_hardening.py` main()
- 证据：旧顺序是先建 `ilink.py.bak-hardened` 再跑补丁；补丁失败
  时打印“backup kept”就返回。R5-40 已指出 rollback 按 mtime
  挑最新的 `.bak-*`，一次失败运行留下的 1.3.2 备份正是 rollback
  可能选中的那一个——失败本身又造出一个新的回滚陷阱。
- 修复：备份移到内存补丁全部成功之后才建；失败时明确打印
  “no backup created”，原文件不动。测试：
  test_apply_failure_leaves_no_backup_and_no_write。

### E-04 — hook 脚本 os.replace 之后有段死代码（低，已修）
- 位置：`hook_hardening.py` main() 尾部
- 证据：写盘后还有一段 `if failed: print(...); return 1`；但
  failed 非空时前面已经 return 1 了，到这里 failed 恒为空。
  死代码本身无害，但它说明这段流程是复制粘贴后没复核过的，
  后人读到会误以为写盘后还有一层失败检查。
- 修复：删除该段，注释说明写盘后的校验由 E-07 的重读校验承担。

### E-05 — 版本 bump 与 hash 补丁共用 P1 编号（低，已修）
- 位置：`apply_hardening.py` main()，版本 bump 分支
- 证据：PATCHES[0] 是 "P1-hash-required"，版本 bump 打印的却是
  "PATCHED: P1-version-bump"；两个不同的步骤共用 P1 前缀，审计
  对账（“P1 修了吗？”）与后续编号（下一个补丁是 P18 还是 P1？）
  都会含糊。同类问题：P9 在 PATCHES_ALL 里、P3 只有 P3b 在脚本里，
  编号本身不连续，但那是历史沿革，只记在 CHANGELOG 里说明，不改名。
- 修复：版本 bump 改名 "PV-version-bump"，失败时记
  "PV-version-bump"；补丁集合另见 E-09 的 HARDENED_PATCHES 标记。

### E-06 — apply 有未用 import，hook 曾在函数内 import（低，已修）
- 位置：`apply_hardening.py` 顶部 `import time`；`hook_hardening.py`
  main() 内 `import os as _os`
- 证据：grep 全文件，`time` 在 apply 里只出现在字符串 "timeout"
  中，从未被调用；hook 的函数内 import 与顶部 import 风格不一。
  小问题，但未用 import 会让后人误以为某处依赖它而不敢动。
- 修复：删掉 `import time`；hook 侧复查时并行组已把 `import os`
  移到顶部，E 组复读确认，不再改动。

### E-07 — 两补丁脚本写盘后都不重读校验（中，已修）
- 位置：`apply_hardening.py` main() 尾部；`hook_hardening.py` main() 尾部
- 证据：旧代码写完 `os.replace` 就打印 OK，既不重读文件核对
  VERSION/HARDENED_BUILD 与新串是否真的落盘，也不跑
  `python3 -m py_compile` / `bash -n`；磁盘写一半、tmp 损坏时
  静默通过，部署时才暴露。
- 修复：写盘后重读文件校验（apply：VERSION 1.3.3、
  HARDENED_BUILD、HARDENED_PATCHES、import secrets、secrets.randbits；
  hook：H1 替换串在、H1 正则不再匹配）；校验失败时从备份恢复
  原文件并返回 1。测试覆盖成功路径；校验失败恢复分支未单独测
  （需注入磁盘故障），记为测试缺口，见 E-24。

### E-08 — 无 dry-run，拒绝时不留可核对的输入指纹（低，部分修）
- 位置：`apply_hardening.py` main()；`hook_hardening.py` main()
- 证据：脚本只有“跑了才知道”的模式：没有 `--dry-run` 预览哪些
  补丁会命中；拒绝输入时（VERSION 不对、已加固）只打印一句话，
  不打印输入文件的 sha256，操作员事后无法证明自己当时拿的是
  哪一份 ilink.py。
- 修复：部分修。两处拒绝与每次运行开头都打印 `input sha256`；
  `--dry-run` 未做——要做需把“算补丁 / 备份 / 写盘”三段拆开，
  本轮只动了备份与写盘顺序，未拆函数结构，留待下次重构时加。
  未修原因：重构风险大于收益，且部署前人工跑一次即有逐条
  PATCHED/SKIPPED 可看。

### E-09 — 加固版无补丁级别标记，无法增量升级（中，部分修）
- 位置：`apply_hardening.py` 版本 bump；`ilink.py` 打补丁后的
  HARDENED_BUILD 常量
- 证据：HARDENED_BUILD 只有一个值 "hardened"，不区分
  P1–P13 版与 P1–P17 版；apply 又拒绝任何含 "hardened" 的文件，
  所以一台已打 P1–P13 的桥想补 P14–P17，只能先找回 1.3.2 备份
  还原再重跑——而 R5-40 的建议恰恰是把备份移出桥目录，备份一丢
  就无路可升级。
- 修复：部分修。版本 bump 增加 `HARDENED_PATCHES = "P1-P17"`，
  以后凭这一行即可分辨补丁集合；CHANGELOG.md 记录集合变更。
  未修原因：真正的增量补丁（对已加固文件追加 P18+）仍未实现，
  apply 仍拒绝 hardened 文件；要做需把“已加固”判定从子串
  "hardened" 改为按 HARDENED_PATCHES 集合比对，属于下次重构。

### E-10 — tmp 文件生命周期残留：无 fsync、无失败清理（低，部分修）
- 位置：`session_crypto.py` save_session_encrypted()；
  `access_control.py` _atomic_write_json()；
  `features.py` queue_for_digest() / consume_digest_queue()
- 证据：写 tmp 后直接 replace，无 fsync（掉电可能丢）；
  写 tmp 中途抛错时 tmp 文件留在数据目录里，无人清理；
  session_crypto 与 features 的 tmp 是写完才 chmod 0600，
  中间有 0644 窗口。并行组 B7-03 已把固定 `.tmp` 名改成 pid
  唯一名，本项只记 fsync/清理/chmod 顺序这部分残留。
- 修复：部分修。四处统一改为：建空 tmp → 先 chmod 0600 →
  写内容 → fsync → replace；写失败时删 tmp。access_control 的
  读-改-写竞态本身由 C-13 的 _file_lock 解决，features 的
  queue/consume 仍无锁（见 E-13），本项不管锁。

### E-11 — session 加密保存：先写密文后 chmod，目录 chmod 失败静默（低，已修）
- 位置：`session_crypto.py` save_session_encrypted()
- 证据：旧代码 `tmp.write_bytes(token)` 在先，`os.chmod(tmp, 0o600)`
  在后，0644 的 tmp 文件里先躺着一份密文；父目录 chmod 失败时
  `except OSError: pass`，0600 文件仍写进一个可能世界可读的目录，
  全程无警告。密文不是明文，定低；但“权限自检”是 P3 的卖点，
  保存路径自己先破了 0600 的承诺。
- 修复：建空 tmp 后先 chmod 0600 再写密文，写完 fsync；
  父目录 chmod 失败打 WARNING 到 stderr，不再静默。

### E-12 — 权限自检是固定清单，新文件要靠人手补（中，已修）
- 位置：`session_crypto.py` check_data_dir_permissions()
- 证据：旧清单只有 8 个文件名；digest_queue.json 与
  binding_confirmations.json 两次漏网都是因为“加了新文件、
  没人记得改清单”（并行组 B7-04/C-17 刚补过这两批）。
  固定清单的结构决定了下一次还会漏。
- 修复：保留并行组补全后的显式清单（已知文件逐个点名），再加
  两道通扫：目录下所有 `*.json` 未列入清单但权限过松时报警；
  所有 `*.tmp*` 残留文件报警。测试：
  test_session_crypto_roundtrip_and_migrate 覆盖这两条。

### E-13 — 读-改-写竞态：access_control 有锁，features 队列没有（中，部分修）
- 位置：`features.py` queue_for_digest() / consume_digest_queue()；
  `access_control.py` RateLimiter.allow() 等
- 证据：access_control 侧并行组 C-13 已加 `_file_lock`
  （fcntl，有则锁、无则退化）；features 的摘要队列仍是裸读-改-写，
  07:30 摘要 cron 与深夜 DND 入队同时发生时，一方可能覆盖另一方
  刚写的内容（items[-100:] 截尾 + replace 是最后写入者胜）。
  窗口很小（cron 每天一次、入队只在 DND 内），定中。
- 修复：部分修。tmp 冲突已由 pid 唯一名解决（B7-03）；
  access_control 侧锁已存在。features 队列加锁未做：要与
  access_control 共用一把锁需跨模块抽公共 helper，本轮未抽，
  避免在并行改动中再引入一个共享模块；缓解：摘要 cron 与
  入队不在同一分钟内跑（WIRING.md §2 已写 07:30 只跑一次）。

### E-14 — 损坏文件处理各模块不一致（中，部分修）
- 位置：`access_control.py` confirm_binding()；
  `features.py` queue_for_digest() / consume_digest_queue()
- 证据：审批文件损坏时 C-03 已定为“抛 RuntimeError，不静默清空”；
  但 confirm_binding() 损坏时仍 `except: recs = []` 再写盘，
  等于一次损坏就丢掉全部绑定确认记录；features 的摘要队列
  损坏时同样静默清空（queue 入队与 consume 都如此）。
- 修复：部分修。confirm_binding() 改为损坏时抛 RuntimeError，
  与 _load_approvals() 一致；测试 test_confirm_binding_corrupt_raises。
  未修部分：features 摘要队列的静默清空是 B7-07 定下的既定约定
  （“损坏的队列清掉，不重读”），改它等于改摘要契约，本轮未动，
  留待契约方确认。

### E-15 — 补丁脚本拒绝输入时不给诊断信息（低，已修）
- 位置：`apply_hardening.py` main() 的 VERSION/hardened 拒绝分支
- 证据：旧代码只打印 "refusing: ..." 一句话；操作员拿错文件
  （如 1.3.3 上游版、已打过补丁的版本）时，无法从输出知道
  自己拿的是哪个版本、哪个 hash，只能反复试。
- 修复：拒绝分支打印输入 sha256 与重打补丁的指引（先还原
  1.3.2 备份，见 WIRING.md）；每次运行开头也打印 input sha256。

### E-16 — PATCHES_ALL 全局替换无期望出现次数（低，未修）
- 位置：`apply_hardening.py` PATCHES_ALL（P9 两条）
- 证据：`text.replace(old, new)` 全量替换，只打印出现次数，
  不校验次数是否等于预期。若上游 1.3.3 在别处新增一个
  `random.randint(0, 0xFFFFFFFF)`（如退避抖动），它会被无声
  改成 `secrets.randbits(32)`，改变分布/语义；E-01 的断言
  只管 PATCHES，不管 PATCHES_ALL。
- 未修原因：期望次数须以 v1.3.2 raw 文本逐个核对后才能钉死；
  B 组“未证实”段已说明浏览器抽取文本无法核对出现次数，
  本轮不凭猜测写数字。缓解：运行输出会逐条打印出现次数，
  部署时人工核对两次打印的次数是否与上轮一致。

### E-17 — 摘要队列有入队无消费：代码已补，文档仍写不可运行的命令（中，已修）
- 位置：`WIRING.md` §2；`features.py`（消费函数）
- 证据：代码侧并行组已补 `consume_digest_queue()`（B7-07）与
  `drain_digest_queue()`（C-08），E 组只剩文档侧：WIRING.md §2
  的 cron 示例仍是 `python3 -c "from features import build_digest; ..."`，
  其中 `...` 不是代码，照抄跑不起来；且 build_digest 只组装已写好的
  两段，不读队列——按文档走永远取不到 DND 攒下的消息。
- 修复：WIRING.md §2 改为可运行的 `drain_digest_queue()` 命令
  （取主人 24 小时内条目），并写明取回后由 Muse 在主聊天写成
  学习/生活两段再调 build_digest 组装、走 proactive 发出。

### E-18 — 绑定编号签发与 corrections.md 写入仍是无代码的步骤（中，未修）
- 位置：`WIRING.md` §4、§5；`access_control.py` confirm_binding()
- 证据：WIRING §4 说“bind 成功后只记‘待确认’，生成绑定编号”，
  但没有任何函数生成这个编号（C-12 已承认上游 bind 后删
  bind_state.json，签发无法复核）；§5 说 worker 把纠正记到
  corrections.md，同样没有任何函数写这个文件（session_crypto
  的自检清单里虽有它，但那只是“检查存在”，不是“写入”）。
  两处都是“文档说有、代码没有”的孤儿步骤，R5-51 的同类问题。
- 未修原因：编号签发规则（格式、有效期、存储位置）与纠正清单
  格式（谁写、去重、过期）是 worker 侧设计，需先定契约再写
  代码；本轮只在 WIRING/AGENTS 里保留流程约束，不写半吊子函数。

### E-19 — AGENTS-hardened.md 只覆盖三节，漏了密钥/摘要/纠正（中，已修）
- 位置：`AGENTS-hardened.md`（全文 30 行旧版）
- 证据：旧版只写绑定、角色、更新三节，未提会话密钥
  （ILINK_SESSION_KEY）、07:30 摘要触发器、DND、纠正回路、
  hook 环境变量，且全文不出现 WIRING.md——只读契约的 worker
  会漏掉所有只在 WIRING.md 里的规则。R5-69 只记了“契约未同步”
  的有无问题，同步后内容仍不全是另一层问题。
- 修复：开头加“本文件只写规则，怎么做见 WIRING.md”；补会话密钥、
  摘要与免打扰、纠正回路、hook 环境变量四节；更新节补
  AGENTS.md.new 对照步骤（见 E-23）。

### E-20 — README 标题重用禁用的版本号后缀，计数散在三处（低，已修）
- 位置：`README.md` 标题与“审计结果速览”
- 证据：标题写 `1.3.3-hardened`——R5-03 明明禁止把带后缀的串
  当版本号（上游 `_parse_version` 会读成 1.3.0），标题却原样
  挂着，部署者照抄进 VERSION 就中招；问题总数 86 硬编码在
  README、AUDIT.md §5、§6 三处，B/C 组一加新问题就全过时
  （复查中途 README 仍写 86，实际已到 119）。
- 修复：标题改为 `1.3.3（hardened）` 并注明 VERSION 是纯数字
  1.3.3；速览计数改为 149（24+62+14+19+30），并注明分项出处。

### E-21 — README 拷贝清单漏了契约与接线文件，制密钥有两条路（低，已修）
- 位置：`README.md`“怎么用这个加固版”第 2、4 步
- 证据：第 2 步只列 5 个 .py 文件，AGENTS-hardened.md、WIRING.md、
  CHANGELOG.md、tests/ 全没提——只拷代码不拷契约，等于没加固；
  第 4 步制密钥用内联 `Fernet.generate_key()` 一行代码，而
  session_crypto.py 明明有唯一的 `generate_key()`，两条路会漂移。
- 修复：第 2 步补上契约/接线/变更记录/tests/；第 4 步改为调
  `session_crypto.generate_key()`。

### E-22 — 无 CHANGELOG，补丁历史只能靠翻 AUDIT 散文（低，已修）
- 位置：`~/workspace/wechat-bridge-hardened/`（缺失文件）
- 证据：P14–P17 是哪一轮加的、为什么加，只散在 AUDIT.md §6 的
  段落里；E 组这轮改了什么，若不记下来，下一轮无法分辨
  “P1–P13 版”与“P1–P17 版”文件。版本演进没有按日期的记录。
- 修复：新增 CHANGELOG.md，按版本/日期记改动与原因；E 组
  改动记在 1.3.3-hardened（E 组复查）一节。

### E-23 — 上游更新写 AGENTS.md.new，我方文档只字未提（中，已修）
- 位置：`WIRING.md` §6；`AGENTS-hardened.md` 更新节
- 证据：上游 README（GitHub main 分支只读文本，2026-12-07
  复核）明确写：更新程序不自动升级 AGENTS.md，只把新版下载成
  部署目录的 `AGENTS.md.new` 备查。我方 WIRING/AGENTS 只写
  “更新后重跑补丁、核对 VERSION”，不提 `.new`——操作员更新后
  契约悄悄回到上游原版，而 ilink.py 的补丁还在，代码与契约脱节，
  R5-04 只覆盖了 ilink.py 被抹掉，没覆盖契约被抹掉。
- 修复：WIRING.md §6 与 AGENTS-hardened.md 更新节补上：
  更新后把 AGENTS-hardened.md 的改动重新对照到 AGENTS.md.new
  上，确认无误再替换 AGENTS.md。

### E-24 — 补丁脚本与新模块零测试，fail-closed 代码无人验证（中，已修）
- 位置：`tests/test_hardened.py`（旧版只覆盖 access_control/features）
- 证据：旧版 8 个测试（后 B/C 组扩到 35 个）只覆盖角色与功能
  helper；apply_hardening.py、hook_hardening.py、session_crypto.py
  这三处最危险的 fail-closed 代码（备份、写盘、版本 bump、加密
  迁移）一个测试也没有。R5-68 称“无测试已修”，修的只是“有测试”，
  不是“关键路径有测试”。
- 修复：新增 TestEMaintainability（9 个测试，合成夹具，不跑上游
  代码）：apply 成功/失败/锚点重复、hook 成功/失败/已加固、
  session_crypto 往返与迁移（本机无 cryptography 时跳过）、
  ILINK_DATA_DIR、绑定确认损坏。交稿时全量 44 个测试通过
  （1 个跳过）；校验失败后从备份恢复的分支未单独测（需注入
  磁盘故障），记为已知测试缺口。

### E-25 — features.py 有从不被读的死配置（低，已修）
- 位置：`features.py` ALLOWED_GROUPS、ACCESS_CONTROL
- 证据：grep 全仓，`ALLOWED_GROUPS = ["本人", "姐姐", "同学"]`
  除定义外无人引用；`ACCESS_CONTROL` 字典同样无人读——
  真正的鉴权在 access_control.py 的 PRIVILEGED_COMMANDS /
  handle_for_role()。改这两个量不会改变任何行为，却像能改行为，
  是误导后人的死配置。
- 修复：删掉 ALLOWED_GROUPS；ACCESS_CONTROL 保留但标注
  “仅文档，不参与鉴权；改规则去 access_control.py”。

### E-26 — 数据目录默认值按各进程 cwd 解析，且无视 ILINK_DATA_DIR（中，已修）
- 位置：`access_control.py` RateLimiter（data_dir 默认 "./data"）；
  `features.py` handle_quick_command()（同款默认）
- 证据：上游 README 明确写数据目录默认 `./data`、可用
  `ILINK_DATA_DIR` 覆盖；我方代码既不用这个环境变量，默认值
  又是相对路径——hook 从桥目录跑、cron 从 $HOME 跑时，各自用上
  不同的 rate_limit.json / todo_today.txt，限流与待办各算各的。
  C-13 的 `abspath()` 只把“各自的相对路径”冻结成绝对路径，
  没解决“各自”本身。
- 修复：两者默认值改为先读 `ILINK_DATA_DIR` 再回退 `./data`
  （显式传参仍优先）；WIRING.md 新增 §7，要求部署时一律显式传
  数据目录。测试：test_rate_limiter_honours_ilink_data_dir、
  test_quick_command_data_dir_honours_env。

### E-27 — QUICK_COMMANDS 把未接通的指令写得像已接通（低，已修）
- 位置：`features.py` QUICK_COMMANDS
- 证据：“订阅”写“特权：订阅更新提醒，仅主人可用”，
  “取消订阅/安装更新”同样不带“未接通”；但 owner 走
  handle_quick_command() 时这三条都回“还没接通”。帮助输出
  把它们与真正能用的“今日待办/帮助”并列，用户分不清哪条能用。
  R5-25/R5-54 只修了“指令要诚实回未接通”，字典里的文案本身
  仍在说反话。
- 修复：三条说明一律以“未接通：”开头；测试
  test_privileged_command_descriptions_say_unconnected。

### E-28 — 我方 JSON 存储无格式版本号，改字段即 breaking change（低，未修）
- 位置：`access_control.py` ApprovalRequest（`ApprovalRequest(**r)`）；
  approval_requests.json / rate_limit.json / digest_queue.json /
  binding_confirmations.json（全部）
- 证据：四个文件都没有 `version` / `format` 字段；下次给
  ApprovalRequest 加字段时，旧文件里的记录 `**r` 会因多余键
  抛 TypeError，record_approval 的去重返回直接崩；rate_limit
  与 digest_queue 同理按形状硬解析。
- 未修原因：加固版未安装、未运行，磁盘上还没有任何一份我方
  格式的文件，现在加版本号字段是零成本，但读端要同时容忍
  “无版本号的老文件”与“带版本号的新文件”，半吊子的容忍
  逻辑比不做好更糟；留待首次部署前，与 B/C 组定一次统一的
  存储格式约定再做。

### E-29 — P17 锚点属于 bind 还是 login，未验证（低，未验证，未修）
- 位置：`apply_hardening.py` P17-bind-login-cap；
  `AGENTS-hardened.md` 绑定节（“bind [seconds] 的秒数上限 300”）
- 证据：P17 的锚点串 `wait_secs = max(0, int(wait_secs))` 本身不带
  函数上下文；B 组“未证实”段已说明浏览器抽取文本无法核对它在
  login/bind 各出现几次、P15 缩进是否一致；本轮一次关键词搜索
  也未能证实。若该行只在 cmd_login 里，AGENTS 说的“bind 上限
  300”就是错的；若出现两次，E-01 的新断言会让补丁直接失败停住
  （fail-closed，安全但部署会卡住）。
- 未修原因：须用原项目本地副本跑补丁脚本看逐条 PATCHED/SKIPPED
  才能定论；本轮任务限定只读文本、不下载代码执行，无法验证。
  记为未验证，不编造结论；部署前核对是必做步骤（见 B 组未证实段）。

### E-30 — README“新发现”旧表过时，仍冒充本轮结果（低，已修）
- 位置：`README.md`“新发现的漏洞 / bug（这轮审计新增）”一节
- 证据：该表只列第一轮的 9 条（V04…B07），标题却写“这轮审计新增”，
  五轮与 B/C/E 三组复查之后仍挂在那里；新读者会以为这就是全部
  新发现，漏掉 R5-01–R5-70、B7-01–B7-14、C-01–C-19、E-01–E-30。
  R5-70 只修了 AUDIT.md 内的数字，没管 README 这张表。
- 修复：该节改为指到 AUDIT.md 第六、七节（三张表的位置与计数），
  并注明旧表只记第一轮 9 条、已经过时。

### 本轮统计
- 新发现：30 项（E-01–E-30）
- 已修：21 项（E-01、02、03、04、05、06、07、11、12、15、17、
  19、20、21、22、23、24、25、26、27、30）
- 部分修：5 项（E-08、E-09、E-10、E-13、E-14）
- 未修：4 项（E-16、E-18、E-28、E-29，其中 E-29 是未验证）
- 测试：44 个通过（1 个跳过：session_crypto 测试因本机无
  cryptography）；改过的文件全部 `python3 -m py_compile` 通过
- 没有 100% 安全。加固版仍未安装、未运行。

## 七、终极复查 D 组：可用性与有人味，5 遍独立检查（2026-12-07）

方面：快捷指令是否全且有真实实现、免打扰与摘要触发、收发类型、
语音真实能力、回复分段、禁语、情绪连续、错误提示是否诚实、
时区（Asia/Shanghai）。只读我方新文件 + GitHub v1.3.2 只读文本
（ilink.py  usage/媒体部分、AGENTS.md 订阅/更新流程），只验证我方
新文件能编译，未运行原项目代码，未安装/登录/扫码。
严重程度沿用本报告标尺：高 = 凭证/远程代码执行/越权；中 = 重复发送、
隐私泄露、拒绝服务、核心需求不可用或静默丢消息；低 = 日志、可用性、
文案与边界情况。本组无高项。

方法：每遍换思路、换检查方法、重新读相关代码，每遍至少用 3 种方法
交叉验证（逐行读、按数据流追踪、按攻击者视角、按用户视角、
按失败场景推演），并用我方文件的实测运行结果（非原项目代码）
验证每个结论；第 1 遍的探针跑在 B/C/E 组改动落盘之前，第 2/3 遍
重新实测当前代码，只记当时仍存在的问题。

### 并行复查去重说明（不计入本组 26 项）

B/C/E 三组与本组同时在改同一批文件，本组初探时发现、复测时已由
 sibling 组修掉的问题不再重复记账：裸肯定词误伤日常聊天（B7-05/
C-07）、关键词误伤陈述句（B7-05）、今日待办过期不校验（C-09）、
落盘文件权限 0600 与 pid-tmp（B7-03/B7-04）、decide_approval 与
RateLimiter 损坏崩溃（B7-09/C-02/C-03/C-13）、ApprovalRequest id
用随机化 hash()（B7-09）、naive datetime 时区（B7-11）、座机与微信号
遮蔽（C-15）、权限自检漏新文件（B7-04/C-17/E-12）、RateLimiter 文件
竞态（C-13）、摘要队列只有入队没有消费（B7-07/C-08）、订阅三指令
文案写得像已接通（E-27）。本组在其修复之上只记残留差量。

### 各遍小结

- 第 1 遍（逐行读 features.py/access_control.py + 用户视角 +
  失败场景推演）：发现 D-01、D-02、D-03、D-04，共 4 项
- 第 2 遍（按数据流追踪：消息→角色→指令→摘要→外发 + 逐行读 +
  失败场景推演）：发现 D-05、D-06、D-07、D-08，共 4 项
- 第 3 遍（攻击者视角 + 用户视角 + 逐行读）：发现 D-09、D-10、D-11，
  共 3 项
- 第 4 遍（失败场景推演 + 用户视角 + 数据流追踪）：发现 D-12、
  D-13、D-14、D-15、D-16、D-17，共 6 项
- 第 5 遍（一致性复查：README/WIRING/AGENTS 与代码互核 + 上游对照
  ilink.py 回复/媒体部分 + 用户视角）：发现 D-18–D-26，共 9 项
- 合计新发现 26 项（D-01–D-26）。已修 24 项，未修 2 项。

### D-01 — humanize_reply 对典型中文段落完全不拆分（中，已修）
- 位置：`features.py` humanize_reply() / _split_sentences()（新增）
- 证据：旧正则 `re.split(r"(?<=[。！？.!?])\s+", text)` 要求标点后有
  空白，但正常中文句号后没有空格。实测：`今天天气不错，适合出门。
  记得带伞，明天有雨。晚上早点睡，别熬夜了。` 返回 1 个气泡，整段
  原样发出；“拆成短气泡”这个有人味核心功能对典型中文悄悄失效。
- 修复：新增 _split_sentences()：中文标点 。！？；… 后无论有无空格
  都拆；英文 .!? 只在“空格 + 大写/中文/引号”后拆，`3.14` 与 `e.g.`
  不拆（保留 R5-59 的英文行为）；再按 <60 字贪心合并短句。
  实测 6 句 150 字段落现为 2 个气泡、内容逐字保留。

### D-02 — 禁语只在句首清理，句中残留；整句禁语还会剩孤儿标点（中，已修）
- 位置：`features.py` humanize_reply()
- 证据：实测 `这道题首先要看条件，其次列方程，最后求解。希望对你有
  帮助。` 原样返回，四个禁语全在。旧代码只做 `p.startswith(b)`，
  句中禁语碰不到；且整句都是禁语时（如“希望对你有帮助。”）旧
  流程会把词去掉、留下孤儿“。”，拼出“条件。。明天继续”。
- 修复：分句后清理使大多数禁语落到句首被去掉；整句只剩标点时丢弃
  该句；禁语表补“作为一个AI/我是AI助手/很高兴为你服务”等变体。
  残留：禁语在句中（如“这道题首先要看条件”）仍保留——句中删词
  会破坏语法，有意不删，见代码注释。

### D-03 — 空回复假装“收到”，掩盖生成失败（中，已修）
- 位置：`features.py` humanize_reply()
- 证据：空串/空白串旧代码返回 `["收到"]`。回复生成失败时 worker
  照此会发一句“收到”，用户以为已受理，实际什么都没做；错误提示
  不诚实。
- 修复：空输入返回 []（什么都不发），WIRING.md 要求 worker 记日志；
  HUMAN_CHAT=False 分支同改。tests 中旧断言同步改为 `== []`。

### D-04 — 气泡无长度上限，第 3 条可并成巨型消息（中，已修）
- 位置：`features.py` humanize_reply()
- 证据：旧代码 `parts[:2] + ["".join(parts[2:])]` 把全部溢出并进第 3 条；
  10 行 × 100 字即并出约 800 字的第 3 条气泡，违背“短气泡”初衷。
  上游取回文本里没找到发送文本长度上限（`len(text` 无匹配），无法
  断言通道上限，只能说未验证。
- 修复：每条气泡上限 300 字（我方自定保守值，见代码注释），超了按
  句切、句内硬切；长内容允许超过 3 条，保内容不丢；`max_bubbles`
  改为期望值并注明。实测 700 字单句切为 3 条、每条 ≤300、内容无损。

### D-05 — 帮助里带参示例承诺了不存在的用法（低，已修）
- 位置：`features.py` QUICK_COMMANDS（“天气”“提醒我”）
- 证据：帮助文案写“用法示例：天气 南宁”“提醒我 明天8点 背单词”，
  但解析与参数存储未实现（R5-52/53 已记缺失本身）。C-06 首词分发后，
  实测主人发“天气 南宁”仍回“‘天气’还没接通”，示例语法实际走不通。
- 修复：两条文案改为“指令不支持带参数，写了城市名也没用”；
  handler 返回不变（仍含“还没接通”，C 组测试不断言文案）。

### D-06 — 订阅三指令：帮助自相矛盾，且 WIRING 无上游优先顺序（中，已修）
- 位置：`features.py` QUICK_COMMANDS / handle_quick_command()、
  `WIRING.md` §1
- 证据：实测主人发“订阅”“安装更新”回“还没接通”，但帮助同一屏
  又追加一行“订阅 / 取消订阅 / 安装更新：走上游流程”。上游确有
  subscribe/unsubscribe/version-check/update-to 命令与 update_offer
  窗口（GitHub v1.3.2 AGENTS.md 与 ilink.py `_write_update_offer`），
  WIRING §1 却把全部快捷指令先路由给 features，于是上游流程永远
  走不通。E-27 已要求三条文案以“未接通”开头，本项不改该约束。
- 修复：三条文案改为“未接通：features 侧未接通；走上游 ilink.py
  subscribe/unsubscribe…，仅主人可用”（仍以“未接通”开头，E-27
  测试通过）；WIRING §1 补路由顺序——上游精确指令先走上游命令，
  再进 features；features 的“未接通”只是兜底。

### D-07 — 摘要问候语写死“早上好”，错峰触发也说早上好（低，已修）
- 位置：`features.py` build_digest() / _digest_greeting()（新增）
- 证据：问候语是固定字符串；cron 时区配错或手动运行时，下午也会
  收到“12月07日早上好”。
- 修复：按小时取问候语（<11 早上好、<14 中午好、<18 下午好、否则
  晚上好）；build_digest 新增可选 `now` 参数以便测试。

### D-08 — 摘要每段无长度上限，5000 字一段整条发出（低，已修）
- 位置：`features.py` build_digest()
- 证据：实测 5000 字“学习”段生成 5016 字摘要，无任何截断；多余
  section 静默丢弃是 B7-14 的契约内行为，不属本项。
- 修复：每段上限 1500 字，超了截断并加“……（只显示了前面一部分）”；
  1500 是我方自定值，上游发送上限未验证，见代码注释。新增可选
  `queued` 参数，drain 出的夜里消息以“【夜里攒下的】”一段并入。

### D-09 — 拒绝与审批请求混同：隐私提问也被记成待批权限（中，已修）
- 位置：`access_control.py` handle_for_role()
- 证据：旧代码精确特权指令与关键词意图都返回 `(REFUSAL, True)`。
  “他电话多少”只是提问，不是权限申请，记成待批会让审批文件与
  主聊天堆满本不该批的东西；批复它在语义上等于“批准透露电话”，
  危险。
- 修复：精确特权指令/短语仍返回 `(REFUSAL, True)`（记审批）；
  关键词意图返回 `(REFUSAL, False)`（只拒绝，不记审批）。WIRING §1
  同步改写。现有测试不断言提问分支的 needs 值，全部通过。

### D-10 — 问机器人自身也被拒：“你叫什么”“你在哪”（中，已修）
- 位置：`access_control.py` _looks_like_owner_data_request()
- 证据：C-10 扩大的关键词含“叫什么/名字/在哪”，配上疑问信号后，
  实测非主人问“你叫什么”“你叫什么名字”“你在哪”一律回“这个我
  不能说，你直接问他本人。”并记审批——机器人连自己的名字都不能
  说，有人味聊天的门面先破了。
- 修复：问句以“你”开头且无主人指代（他/你的/本人/甲烽）时，豁免
  “叫什么/名字/在哪/住哪/位置/定位/生日”这组关键词；“你的名字是
  什么”“他叫什么”“你家在哪”（“家在哪”不在豁免组）仍拒绝。残留：
  豁免只决定消息能否进聊天层，LLM 仍不得用主人资料作答，主防线
  仍是“不取主人数据”，见代码注释。

### D-11 — handle_for_role_with_windows() 第二返回值语义未定义（低，未修）
- 位置：`access_control.py` handle_for_role_with_windows()
- 证据：主人确认词在订阅/更新窗口内时返回 `(None, True)`。按
  handle_for_role 的元组约定，True =“需要主人批复”；但这是主人
  自己的决定，不需要再批复。True 也可能被 C-07 的原意读作“已确认
  可执行”。两种读法都没有调用方可以验证（worker 尚不存在），改
  任意一边都可能改错 sibling 的约定。
- 未修原因：语义待明确，不宜在本轮猜改。缓解：worker 不要依赖这个
  True 判定可执行，改用 subscribe_ask_active()/update_offer_active()
  自查窗口；C 组补约定后本项可关闭。

### D-12 — queue_for_digest 遇损坏队列静默丢掉已攒消息（低，已修）
- 位置：`features.py` queue_for_digest()
- 证据：旧代码 JSON 解析失败时 `items = []`，直接覆盖写回，队列里
  已攒的 DND 消息无声消失（与 C-03“损坏审批文件不得静默清空”
  同类问题；consume_digest_queue 的清空是既定约定，不属本项）。
- 修复：损坏文件改名移至 `<队列>.corrupt-<时间戳>`（0600）并打
  stderr 警告，再起新队列；新消息仍入队。

### D-13 — 限流超限静默丢弃，用户以为桥死了（低，已修）
- 位置：`features.py` RATE_LIMIT_REPLY（新增）、`WIRING.md` §1
- 证据：RateLimiter.allow() 只返回 False，WIRING 只写“超限不处理”。
  主人 1 分钟发第 31 条、其他人第 11 条时无任何反馈，看起来像桥坏了。
- 修复：新增固定提示 `RATE_LIMIT_REPLY = "你发得太快了，歇一分钟
  再发我。"`；WIRING 要求超限时最多回一次，不要每条都回。

### D-14 — is_dnd_now 对带时区 datetime 不换算（低，已修）
- 位置：`features.py` is_dnd_now()
- 证据：B7-11 只修了 naive 输入。实测带 UTC 时区的 15:00（= 上海
  23:00，应为 DND）返回 False；14:00 UTC（= 上海 22:00）也返回
  False——按 UTC 小时判了 DND。
- 修复：aware 输入先 `astimezone(TZ)` 再取小时；naive 仍按 B7-11
  当作上海时间。

### D-15 — 07:30 摘要无可运行触发路径（中，已修）
- 位置：`features.py` main() / load_digest_sections()（新增 CLI）、
  `WIRING.md` §2
- 证据：WIRING 旧版只有 `python3 -c "from features import build_digest; ..."`
  伪代码（`...` 不是代码），且没定义 sections 文本从哪来、队列谁消费、
  空摘要怎么不发。C 组后补的 drain 单行只解决了取队列一步，全链路
  仍拼不起来。
- 修复：新增 CLI：`python3 features.py --digest data/digest_sections.json
  --queue data/digest_queue.json --owner <owner_id>` 打印摘要（exit 0），
  空摘要 exit 1 且无 stdout，cron 用 `&&` 链即不会发空白消息；
  `--clear-queue` 只在发送成功后清队列；sections 文件格式为
  `{"学习": "...", "生活": "..."}`，缺文件等于空摘要、损坏则报错退出。
  WIRING §2 给出完整可抄 cron 行（含 `TZ=Asia/Shanghai`）。

### D-16 — 摘要队列 100 条上限静默丢最旧消息（低，已修）
- 位置：`features.py` queue_for_digest()
- 证据：`items = items[-100:]` 无声丢弃超出的最旧条目；DND 一夜
  超过 100 条推送时主人第二天看不到丢了哪几条。
- 修复：超限时打 stderr 警告（含丢弃条数）；上限本身保留。

### D-17 — WIRING §2 摘要消费顺序自相矛盾（中，已修）
- 位置：`WIRING.md` §2
- 证据：旧版一处写“摘要发送后必须调 consume 清空队列”，另一处写
  “先 consume 再 build_digest”；而 drain_digest_queue() 内部已经
  调 consume——三处说法互斥，且“先清后发”意味着 drain 后、发送前
  进程崩了，夜里消息就丢了。
- 修复：WIRING 改为唯一顺序 drain → build → require_push_to_owner()
  → send（带 --key）→ 成功后 --clear-queue；写明崩溃窗口与补救
  （用同一份摘要文本重试，不要重新 drain）。代码未动。

### D-18 — README 把未接通功能写得像已生效（中，已修）
- 位置：`README.md` “新增功能”第 1/2/3/4/6 条
- 证据：第 2 条把 12 条快捷指令并列，读起来像全通了，实际只有
  “帮助”和“今日待办”通了；第 1/3 条“早上 07:30 一次性发摘要”
  “桥只负责按时推”没提 cron 要自己设；第 6 条“主聊天说学习通进度
  就推送”没提调用链尚未接成；第 4 条“拆成最多 3 个短气泡”与 D-04
  的新规则（长内容可超 3 条）不一致。
- 修复：逐条改写为诚实状态（12 条里 2 条通、7 条未接通、3 条走上游；
  摘要要设 cron；学习通推送待接线；气泡规则与代码一致）。

### D-19 — 语音/视频收到后无现成诚实回复；语音外发无拦截（中，已修）
- 位置：`features.py` media_reply_for_inbound() / can_send() /
  media_failure_reply()（新增）、`WIRING.md` §1
- 证据：上游 ilink.py 证实：语音只收 .silk（`{3: "silk"}`）、全文无
  transcri/asr；send-voice 注明通道静默丢弃发出的语音条。但我方
  代码没有“收到语音回什么”的现成回复，也没有按 item_type 分发；
  worker 要么即兴编回复，要么把 .silk 路径喂给 Muse 当文字读，
  要么尝试发语音条而用户永远收不到。
- 修复：新增 `media_reply_for_inbound(item_type)`（3=语音、5=视频，
  其余返回 None）、`can_send(kind)`（语音恒 False）、
  `media_failure_reply(reason)`（未知原因回 download_failed，不泄
  内部错误串）；WIRING §1 要求按此接线。

### D-20 — 身份问答依赖回复文本触发，用户原文无入口（低，已修）
- 位置：`features.py` is_identity_question()（新增）、`WIRING.md` §1、
  `AGENTS-hardened.md`
- 证据：humanize_reply 只看生成的回复文本，且 B7-06 又把触发限在
  回复 ≤12 字；实测“你是不是AI？对，我是 Muse。”（17 字）不再触发
  IDENTITY_ANSWER。用户问“你是不是 AI”能否得到诚实回答，取决于
  Muse 的措辞恰好撞上触发串，不可靠。
- 修复：新增 `is_identity_question(用户原文)`，worker 在生成回复前
  先查，命中直接回 IDENTITY_ANSWER；WIRING 与 AGENTS-hardened
  同步写明。说明：被直接问到时诚实承认是 Muse，“看不出来是 AI”
  指平时说话像人，不指撒谎。

### D-21 — 今日待办只接 FileNotFoundError，且无大小上限（低，已修）
- 位置：`features.py` handle_quick_command() “今日待办”分支
- 证据：实测 todo_today.txt 是目录时抛 IsADirectoryError 直出 handler，
  整轮 hook 崩掉；超大文件会整篇返回成一条巨型消息。
- 修复：改接 OSError，读不到时回“今天的待办还没读到，先在主聊天问我。”；
  最多读 4001 字，超了截断并加“……（只显示了前面一部分）”。

### D-22 — redact 的 \b 在中文标签旁失效，证件号/座机/微信号不遮（中，已修）
- 位置：`access_control.py` redact_for_non_owner()（_LANDLINE/_WXID/
  _STUDENT_ID/_ID_CARD）
- 证据：`\b` 是 Unicode 词边界，中文字符算词字符。实测“身份证
  110101900101123”“座机010-12345678”“微信wxid_ab12”全部原样
  漏过——正是人们日常的写法；反过来带空格的 15 位单号
  “单号 123456789012345”却被当证件号遮掉（C-15 的座机修复同样带
  这个 \b 缺口）。
- 修复：`\b` 改为数字前后向断言 `(?<!\d)/(?!\d)`（微信号用
  `(?<![A-Za-z0-9_])`）；15 位身份证号加 YYMMDD 日期校验
  （月 01–12、日 01–31），带空格的 15 位单号不再误遮。残留：
  日期恰好合法的 15 位单号仍会被遮，见代码注释。

### D-23 — AGENTS-hardened.md 缺 DND/摘要/有人味/纠正指针（低，已修）
- 位置：`AGENTS-hardened.md`
- 证据：该文件自称“替换上游 AGENTS.md 后使用”，却只覆盖绑定/
  角色/认领租约/更新四节；DND、摘要触发、humanize 空回复规则、
  身份问答、语音收发、纠正回路、限流反馈全无指针，worker 只读
  它会漏掉半套约定（E-19 修的是密钥/摘要/纠正的另一部分，不重叠）。
- 修复：新增“可用性与有人味”一节，逐条指向 WIRING.md。

### D-24 — WIRING 气泡 typing 刷新无具体命令示例（低，已修）
- 位置：`WIRING.md` §1
- 证据：原句“气泡间停 1-2 秒并刷新 typing”没给命令；上游确有
  `ilink.py typing <to> <start|stop>`（v1.3.2 usage），worker 要现猜。
- 修复：补上 `ilink.py typing <to> start` / `stop` 的写法。

### D-25 — 代码块整段返回，超长单气泡（低，未修）
- 位置：`features.py` humanize_reply() 的 ``` 分支
- 证据：含 ``` 的回复整段返回一个气泡；长代码块即超长单条消息，
  且绕过 D-04 的 300 字上限。
- 未修原因：代码块中间切断会破坏代码，无法在不丢格式的前提下分
  段。缓解：worker 对超长代码回复改发文件，不走气泡。

### D-26 — 纠正回路无落盘 helper（低，已修）
- 位置：`access_control.py` append_correction()（新增）、`WIRING.md` §5
- 证据：WIRING §5 承诺“纠正记到 corrections.md”，但没有任何函数
  写这个文件；E-18 也记了本项未修（绑定编号签发仍无代码，仍未修）。
  “会成长”缺了这环就是空话。
- 修复：新增 `append_correction(data_dir, sender_id, text, role)`：
  只有主人的纠正才记（非主人返回 False、不建文件），追加一行
  “- YYYY-MM-DD HH:MM sender: 纠正内容”（≤500 字），文件 0600。

### 本轮统计
- 新发现：26 项（D-01–D-26）
- 已修（我方代码/文档）：24 项（D-01–D-10、D-12–D-24、D-26）
- 未修：2 项（D-11 窗口函数返回值语义待明确；D-25 代码块分段会
  破坏格式，各有原因与缓解办法，见上）
- 去重：B/C/E 组并行修掉的 11 项不计入本组（见本节去重说明）
- 新增测试：tests/test_hardened.py 增 TestDFixes 18 个测试，全量
  62 个测试通过（44 旧 + 18 新，1 个跳过：session_crypto 测试因
  本机无 cryptography，与改动前一致）；改过的文件全部
  `python3 -m py_compile` 通过
- 没有 100% 安全。加固版仍未安装、未运行。

## 七、终极复查 A 组：安全方面，5 遍独立检查（2026-12-07）

方法：每遍换思路、换检查方法、重新读相关代码；每遍至少用 3 种交叉
验证（逐行读、按数据流追踪、按攻击者视角、按用户视角、按失败场景
推演）。检查点：凭证、自动更新、重定向/SSRF、注入、路径穿越、文件
权限、日志泄露、随机数、TLS、锁并发、重放、越权。只读上游 GitHub
v1.3.2 文本与我方加固版文件；未运行原项目，未安装、未登录、未扫码。

五遍分工与发现数：
- 第 1 遍（逐行读我方新文件最新版 + 补丁脚本）：4 项（A-02、A-07、A-08、A-09）
- 第 2 遍（数据流追踪：密钥→Fernet、审批记录生命周期、绑定编号
  生命周期、迁移、摘要队列）：3 项（A-04、A-05、A-06）
- 第 3 遍（攻击者视角：恶意 tag、服务端伪造发信人、本地同机用户、
  symlink）：2 项（A-01、A-03）
- 第 4 遍（用户视角 / 失败场景推演：损坏记录、时钟 skew、超大待办、
  发布说明社工）：3 项（A-10、A-11、A-12）
- 第 5 遍（上游对照交叉验证 + 他组残留复核）：0 项新发现（只做验证
  与残留落实）

### A-01（中）—— update-to 的 tag 无字符白名单

- 位置：上游 `ilink.py` `cmd_update_to()`；修复在我方
  `apply_hardening.py` 新增补丁 **P18**。
- 问题：旧补丁只拦 `/` 与 `..`，tag 可拼进下载 URL 与备份文件名；
  `1.3.2?x=1`、`1.3.2#frag`、`1.3.2@evil`、`1.3.2+build`、含空格
  的 tag 都能通过。
- 修复：已修。P18 要求
  `re.fullmatch(r"[A-Za-z0-9._-]+", tag)`，否则
  `UPDATE_FAILED:bad_tag`；`HARDENED_PATCHES` 改为 `"P1-P18"`。
  隔离测试 15 组 tag 全过（放行 `v1.3.2`/`1.3.2`/`1.3.2-rc1`/
  `v1.3.2_beta`；拒绝空、`a/b`、`..`、`../x`、`?x=1`、`#frag`、
  `%2e%2e`、`@evil`、`+build`、含空格）。
- Caveat：P18 锚点凭浏览器抽取的压缩换行文本核对，未逐字核对
  raw；E-01 的恰好一次检查会在锚点不符时 SKIPPED 停住，不写盘。

### A-02（低）—— 审批/窗口记录字段类型损坏可拖垮整批

- 位置：`access_control.py` `record_approval()` /
  `decide_approval()` / `is_approved()` / `prune_approvals()` /
  `subscribe_ask_active()` / `update_offer_active()`。
- 问题：`expires_at` 为字符串时 `int()`/比较抛错；`ApprovalRequest(**r)`
  多余键抛 TypeError；一个坏记录能拖垮整批审批与窗口判断。
- 修复：已修。新增 `_as_int()` 容错取整（坏值当 0/过期处理）+ 键
  过滤 + 数值字段强制转换，6 处调用点。
- 去重边界：C-03/B7-09 只管 JSON 层损坏，E-28 只管未来 schema
  演进；本条是记录层字段类型损坏。

### A-03（低，未修）—— 角色隔离完全信任服务端上报的发信人

- 位置：`access_control.py` `classify_sender()`。
- 问题：只是字符串相等比较；协议无发信人签名，服务端伪造
  `from_user_id` 即可冒充主人。残留信任假设，无法在我方代码内
  根治。
- 未修原因：需上游协议改动（发信人签名或服务端身份校验）。
- 缓解：代码注释已写明——只信任腾讯官方服务端；绑定后用
  `load_primary_owner_id()` 核对；登录异常先停桥。

### A-04（低）—— 会话密钥只走环境变量，.enc 无大小上限，坏密钥裸抛错

- 位置：`session_crypto.py` `_fernet()` / `load_session_encrypted()`。
- 问题：环境变量被子进程全继承，`/proc/<pid>/environ` 同用户可
  见；`.enc` 无大小上限；坏密钥裸抛错。
- 修复：已修。支持 `ILINK_SESSION_KEY_FILE`（0600 密钥文件，环境
  变量优先；文件权限过松打 WARNING）；密钥 strip + 解析失败包成
  RuntimeError；`.enc` 超 1MB 拒绝读。README / AGENTS-hardened.md
  已补提醒（不要把密钥值贴进 shell history / profile / 聊天）。

### A-05（低）—— migrate_session 与上游 save_session 竞态

- 位置：`session_crypto.py` `migrate_session()`。
- 问题：迁移读明文后、删明文前，上游可能已写新 token；删明文
  可能删掉新 token。
- 修复：已修。读前记 (mtime_ns, size)，删前复核，变了就报
  RuntimeError 且不删。

### A-06（低）—— 安全删除/迁移跟随 symlink

- 位置：`session_crypto.py` `secure_delete_plaintext_session()` /
  `migrate_session()`。
- 问题：清零会毁掉链接目标文件。
- 修复：已修。操作前 `is_symlink()` 时拒绝（secure_delete 返回
  False；migrate 抛错）。

### A-07（低）—— 自检漏掉 send_audit.jsonl 与 media/ 下的文件

- 位置：`session_crypto.py` `check_data_dir_permissions()`。
- 问题：`send_audit.jsonl` 以 `.jsonl` 结尾，不在自检名单，也不在
  E-12 的 `*.json` 横扫里；`media/` 下的文件无人抽查。
- 修复：已修。名单补 `send_audit.jsonl` + `*.jsonl` 横扫 + media
  文件抽查（前 5 个）。

### A-08（低）—— tmp 名缺线程 id，同进程并发写会撞名

- 位置：`access_control.py` `_atomic_write_json()`、
  `session_crypto.py` `save_session_encrypted()`、
  `features.py` `queue_for_digest()` / `consume_digest_queue()`。
- 问题：tmp 名只有 pid，上游 `_atomic_write` 用 pid + 线程 id；
  同进程两线程并发写同一文件会撞名。
- 修复：已修。四处 tmp 名均加 `threading.get_ident()` + 毫秒。

### A-09（低）—— _file_lock 的 flock 失败分支漏关 fd

- 位置：`access_control.py` `_file_lock()`。
- 问题：flock 抛错后 fd 未关闭，泄漏文件描述符。
- 修复：已修。except 里 close 后再置 None。

### A-10（低）—— drain_digest_queue 放行未来时间条目

- 位置：`features.py` `drain_digest_queue()`。
- 问题：只判 `age_hours > max_age_hours`；时钟 skew 或手改队列
  文件导致 `queued_at` 在未来时，age 为负，放行进 24 小时窗口。
- 修复：已修。改为要求 `0 <= age_hours <= max_age_hours`。

### A-11（低）—— 今日待办无大小上限返回全文（已由 D-21 实现，A 组复核）

- 位置：`features.py` `handle_quick_command()` “今日待办”分支。
- 问题：A 组第 4 遍发现时以为待办文件无界返回全文。
- 修复：已修复——但修复者是 D 组：D-21 已实现读取上限 4000 字
  + 截断标记“只显示了前面一部分”。A 组复核确认该上限已覆盖本
  条，未另加第二重 2000 字截断（避免两套标记、两套上限打架；
  初版 A-11 补丁已撤销）。测试 `test_todo_truncation` 钉住 D-21
  的上限与标记。

### A-12（低，未修）—— 版本通知把发布说明原文经主动推送发给主人

- 位置：上游 `ilink.py` `_update_notify_text()`。
- 问题：release body（800 字，未过滤）与 P1 的 hash 同一信源
  （R5-11）；可夹带社工诱导，主动推送直达主人。
- 未修原因：需上游设计（发布说明过滤/只发链接不发全文）。
- 缓解：README / WIRING 已提醒——安装更新前先在 GitHub 网页核对
  release 内容。

### 他组残留落实（不计新编号）

- **E-13 残留**：`features.py` 摘要队列加 `_file_lock`（复用
  `access_control` 的锁，import 失败时退化为 no-op）。
  `queue_for_digest` 与 `consume_digest_queue` 均已包进锁；并发
  测试 4 线程 × 25 条入队，100 条不丢。
- **E-18 前半部分**：绑定编号签发/核对有了代码（C-12 只论证了无法
  复核上游 bind_state.json；本实现是另一条路——worker 在 bind
  成功时自己登记签发）。新增 `record_pending_binding()`（TTL
  3600 秒，过期清理，同一编号发给不同人返回 False，已确认过的
  编号不重发）+ `confirm_binding()` 只认登记过、未过期、未使用的
  编号；已确认过的编号仍返回 True（幂等，保 B7-08）；损坏文件仍
  抛 RuntimeError（保 E-14）。WIRING §4 已同步。旧测试 B7-08 /
  C-12 只加了 `record_pending_binding` 前置行，原断言意图不变。
- **E-10 残留**：`_atomic_write_json` 的 fsync + 失败清理，并行组
  已补，复读确认。

### 本轮统计

- 新发现 12 项（A-01–A-12）；已修 10 项（A-01、A-02、A-04、A-05、
  A-06、A-07、A-08、A-09、A-10、A-11，其中 A-11 由 D-21 实现、
  A 组复核）；未修 2 项（A-03、A-12，均有原因与缓解）。
- 总计：86 + 14（B 组）+ 19（C 组）+ 30（E 组）+ 26（D 组）
  + 12（A 组）= **187 项**。
- 测试：新增 TestAFixes（8 个测试：P18 字符集、审批坏类型容错、
  窗口坏类型容错、pending 绑定流程、drain 未来时间、摘要队列
  并发、待办截断、session_crypto 源码标记）；E 组测试
  `test_apply_success_writes_backup_and_version` 的
  `HARDENED_PATCHES` 断言由 P1-P17 更新为 P1-P18。
  全套 70 个测试通过（1 个跳过：本机无 cryptography，与改动前
  一致）；此前既有的 1 个失败（D 组进行中的 humanize 改动）已由
  D 组修好。改过的文件全部 `python3 -m py_compile` 通过。

### 未证实（不记为问题）

- P18 锚点凭浏览器抽取的压缩换行文本核对，未逐字核对 raw。
- P15/P17 锚点已在 B 组未证实段；P9 是否覆盖全部 `random.*`
  调用点未证实；C-07 的两个 86400 TTL 断言未证实。
- 未读到 / 未证实：ilink.py 后半段（headers、`api()`、`_send_raw`、
  `cmd_poll`、`cmd_bind`、`cmd_login`、`_follow_login_redirect` 的
  else 分支是否用 urljoin）、daemon.py 全文、hook 脚本全文。
- 没有 100% 安全。加固版仍未安装、未运行。


---

## 第八节：终极复查（5 遍检查 + 5 遍测试，2026-12-07）

方法：5 个并行子代理各完整检查整个项目一遍，方法分别为逐行精读（F1）、数据流追踪（D2）、攻击者视角（X）、用户视角与失败场景推演（U4）、上游对照复核与文档一致性（F5）。每遍只读文本，未运行原项目代码，未安装/登录/扫码。

### 5 遍检查各发现

| 遍 | 方法 | 新发现（原始） |
|---|---|---|
| 1 | 逐行精读 F1-01–F1-25 | 25 项（高 1、中 8、低 16） |
| 2 | 数据流追踪 D2-01–D2-25 | 25 项（高 1、中 9、低 15） |
| 3 | 攻击者视角 X-01–X-25 | 25 项（高 5、中高 2、中 9、低-中 5、低 4） |
| 4 | 用户视角 U4-01–U4-30 | 30 项（高 8、中 16、低 6） |
| 5 | 上游对照 F5-01–F5-16 | 16 项（中 2、低 14） |
| 合计原始 | | **121 项** |

### 跨遍去重

5 遍独立工作，同一根因被多遍命中 18 组，代表性重叠：/tmp 摘要明文（U4-03/D2-06/F1-06）、revoke 不完整（F1-07/X-06/D2-13）、confirm_binding 无锁（U4-20/D2-11/F1-21）、P17 仅 bind（F1-11/F5-03）、README 175 项（F1-17/F5-06/D2-19）、AGENTS 隐私记审批矛盾（F1-08/X-22）、视频外发（F1-16/D2-20/U4-19）、摘要 queued 无上限（U4-09/D2-10/F1-13）、迁移 TOCTOU（X-05/F5-14/F1-20）、审批无规范化（F1-04/X-16/D2-04）、摘要收件人校验（F1-05/D2-07/X-21）、绑定编号可猜（F1-15/D2-23/U4-07）。去重后**独立新问题约 103 项**，总计 **187 + 103 = 290 项**（去重为人工归并估计，原始 121 条逐条见各遍报告）。

### 本轮已修复（我方文件）

- **F1-01（高）**：VERSION 由 1.3.3 改为 1.3.2.1（_parse_version 只取前 3 段，比较为 (1,3,2)，上游 1.3.3 更新仍可见；纯 1.3.3 会与上游下个版本正面碰撞、永久收不到更新）。
- **X-02**：审批 request_id 改为 `secrets.token_hex(6)` 随机，不再由 sender+command+秒级时间戳可离线算出。
- **X-03**：批准改为一次性，新增 `consume_approval()`；`is_approved()` 拒绝已消费记录。
- **F1-04/X-16/D2-04**：新增 `canonical_command()`，审批记录与复核统一归一化；执行入口缺口仍在（见未修）。
- **D2-03**：`_load_approvals`/`_load_pending_bindings` 过滤非 dict 元素。
- **X-11**：`append_correction` 默认 role 改为 "other"（fail-closed），文本去换行。
- **F1-09**：redact 顺序改为证件号先于手机号，补 QQ/银行卡/护照正则（手机号仍有分隔符残留，见未修）。
- **U4-02**：`load_digest_sections` 增加 36 小时新鲜度校验，过期拒绝发送。
- **U4-04**：`is_identity_question` 仅 ≤12 字才命中。
- **F1-12**：今日待办标记补“今天/今日”与非零填充日期。
- **F1-13**：`build_digest` 的 now 做 `astimezone(TZ)`。
- **F1-16**：`SUPPORTED_OUTBOUND` 加入“视频”（上游 send-video/proactive-video 存在；语音仍禁）。
- **D2-25**：`ZoneInfo("Asia/Shanghai")` 缺 tzdata 时回退到 UTC+8。
- **U4-03/D2-06/F1-06**：WIRING §2 cron 改为 `mktemp` 0600 + `trap rm` + `TZ=Asia/Shanghai date` + 显式 `ILINK_DATA_DIR`。
- **F1-19**：`apply_hardening.py` 非法 UTF-8 输入拒绝而非 traceback。
- **F1-23**：补丁脚本 tmp 名加线程 id + 毫秒。
- **F5-03**：P17 改名 `P17-bind-cap`（仅 bind，login 未封顶）。
- **X-23**：P18 tag 须含至少一个字母/数字，"." 不通过。
- **F5-06/F5-07**：README 175→187 项；AUDIT 第五节 13→14 项安全漏洞。
- **U4-06**：`save_session_encrypted` 拒绝保存无 bot_token 的空会话。
- **X-25/F1-25**：`load_session_encrypted` 拒绝 symlink。
- **F5-11**：session_crypto 文档字符串补 KEY_FILE 方式。
- 其余高/中项（如 U4-01 更新后无自检、X-01 非主人肯定词窗口、X-04 绑定确认非原子死锁、D2-01 会话加密无消费者、F5-01 更新后重跑被拒、U4-08 摘要发送无 DND 守门）已在各遍报告中定位并给出修复方案，**本轮未全部落地**，见未修清单；把方案只写进文档不等同于修复。

### 未修（诚实清单，本轮新增）

- **U4-01**：更新后加固被抹掉且无人发现——需新增 `verify_hardening()` 运行时自检，未实现。
- **X-01**：非主人肯定词在订阅/更新窗口打开时可被上游当主人同意——加固层未在非主人分支查窗口。
- **X-04**：绑定确认两文件非原子，崩溃后永久死锁；确认无过期/撤销。
- **D2-01**：会话加密无消费者——上游仍读写明文 session.json；未接线前不得删明文（AGENTS-hardened 待同步改写）。
- **F5-01/F1-02**：update-to 后重跑补丁必然被 VERSION 门控拒绝；真实升级须人工逐条移植 P1–P18，尚无按版本分发的锚点表。
- **X-06/D2-13/F1-07**：revoke 仍不完整（本轮只补了 owner 移除与窗口清理的入口，仍需 worker 按顺序调用并自检）。
- **C-19/U4-12**：非主人语音绕过全部文本关卡；语音转写字段是否真实存在仍未证实（上游 README 称有转写，ilink.py 全文未见 transcri/asr）。
- **A-03**：角色隔离信任服务端上报的 from_user_id，协议无发信人签名。
- **其余**：重定向带 token 跳转、send-media 任意文件外发、媒体下载阻塞 poll、引用 fragment/回显覆盖、warm worker 串人、AES-ECB、无 TLS pinning、发语音条通道不支持、rollback 交换原子性、health/watchdog 语义——原因与缓解见第六、七节。

### 已关闭的旧未证实项（F5 遍证实）

- P15 锚点：上游 L3093 唯一出现，缩进 12 空格正确。
- P17：仅 bind，login 未封顶（F5-03）。
- P1 return 缩进：上游 L1576–1580，8 空格正确。
- P9 覆盖面：上游 random 调用 11 处全部覆盖（9 处 randint 0xFFFFFFFF + 1 处 0xFFFFFF + 1 处 getrandbits），其中 2 处非 client_id（绑定锁 token、X-WECHAT-UIN 头）也被改，同值域、无破坏。
- P1–P18 其余锚点在 v1.3.2 文本中各恰好出现 1 次；H1 正则在 hook 真实行恰好匹配 1 次。

### 未证实（不计入问题）

- P2 的 `idc-\d+\.weixin\.qq\.com` 分支在上游四份文本中出现 0 次，真实登录跳转是否用该主机未证实。
- v1.3.2 ilink.py / ilink-watch.sh 的期望 sha256 具体值未取得，不编造（F5-12：缺失钉死值本身是问题）。
- hook 脚本 L629–750 尾部、ilink.py 7152 行未逐行通读的部分。

### 5 遍测试（见 tests/TEST-REPORT.md）

1. 编译与静态检查：`python3 -m py_compile` 全部我方文件通过。
2. 单元测试全跑：见 TEST-REPORT.md（基线 70 通过 1 跳过；本轮新增测试后见报告）。
3. 补丁脚本 fail-closed 测试：假文件缺失锚点报 SKIPPED 退出 1；成功路径备份原子写。
4. 权限隔离场景测试：主人/非主人、审批、限流、隐私遮蔽。
5. 边界与失败场景测试：空回复、超长、时区、DND、摘要队列、损坏文件。

没有 100% 安全。加固版仍未安装、未运行。

## 第九节：补漏洞专项（2026-12-07，修上一轮最严重的 5 项 + 扫未修清单）

方法：只改我方文件，只读文本，未运行原项目代码，未安装/登录/扫码。
基线：`python3 -m py_compile` 通过；`python3 -m unittest discover -s tests`
80 测试 79 通过 1 跳过（本机无 cryptography）；带 cryptography 的 venv
里跑同一套测试，暴露出一个旧测试 bug（见下）。

### 本轮已修复

**优先级 5 项（上一轮最严重）：**

- **U4-01（高）**：新增 `verify_hardening.py`。启动/每次轮询前检查
  VERSION == 1.3.2.1、HARDENED_BUILD / HARDENED_PATCHES 标记、关键补丁
  特征（P1 hash 强制、P2 重定向白名单、P6 媒体域名白名单、P18 tag 白名单、
  P20 跨域跳转、P21 账本 7 天、P22 不推 release notes、P9 secrets、
  P10 引用缓存、P11 去重上限）、AGENTS.md 是否还是加固版契约、hook
  H1 脱敏标记与 manifest hash、数据目录权限、ILINK_CLIENT 是否指向
  桥外、fcntl 是否可用。没通过时退出 1、打印主聊天报警（含恢复方法：
  从 .bak-hardened 恢复或重打补丁），桥停下、什么都不发。备份清理
  `prune_backups()` 只留最新一份，且自检没通过时拒绝清理（不毁回滚
  路径）。已接进 WIRING.md §0（必经流程）和 AGENTS-hardened.md
  （启动前自检节）。测试：假加固文件通过、抹掉 P1 检出、版本号
  1.3.2 检出、上游 AGENTS.md 检出、备份清理与拒绝。
- **X-01（高）**：新增 `access_control.is_window_decision()` 作为唯一
  权威判定：只有主人 + 显式特权词或裸肯定词 + 主人自己的窗口打开时
  才是决定；非主人的肯定词永远不是决定。`handle_for_role_with_windows()`
  的第二个返回值改回“是决定”并以此函数为准（D-11 语义纠正）。
  新增 `non_owner_affirmative_in_owner_window()` 检测器。已接进
  WIRING.md §1 与 AGENTS-hardened.md。测试发现并修复了一个真 bug：
  文档一直说主人窗口内的裸“好”是决定，但 CONFIRM_WORDS 里根本没有
  “好”——`is_window_decision("好", owner, ...)` 返回 False，主人的
  “好”一直被静默忽略。新增 `BARE_AFFIRMATIVE_WORDS` 集合修掉。
- **X-04（高）**：`confirm_binding()` 改成单文件原子写：确认只改
  pending_bindings.json 里那条记录的状态（pending → confirmed），
  不再写第二个 binding_confirmations.json；中途崩溃要么没确认（可再
  确认），要么已确认，不会永久死锁。`is_binding_confirmed()` 改读
  pending 文件，旧版确认文件只读不写（升级不丢已确认绑定）。新增
  `prune_pending_bindings()` / `prune_binding_confirmations()`。
  旧测试 `test_confirm_binding_dedup_and_empty` 与
  `test_confirm_binding_corrupt_raises` 按新行为更新。
- **D2-01（高）**：新增 `session_crypto.EncryptedSessionStore`
 （load/save 只走 session.json.enc，缺密钥/损坏时抛错、绝不回落明文；
  `is_wired()` / `wiring_status()` 自检）与 `wire_session_store()`
  （迁移 + 状态报告）；新增 `patch_session_wiring.py`（P19 补丁，
  把上游 load/save_session 换成加密版，锚点不符拒绝、不写盘、
  编译校验、备份、写后复核）。WIRING.md 新增 §8、AGENTS-hardened.md
  会话密钥节同步：**接线前不得删明文，接线 + is_wired() 确认后才删**。
  锚点诚实说明：P19 的 load/save 锚点取自审计时读到的 v1.3.2 文本，
  若与手头文件不符，脚本拒绝是正确结果，改用 EncryptedSessionStore。
- **F5-01**：新增 `upgrade_porting.py`（对 P1–P22 逐条报告
  APPLIES / MISSING / AMBIGUOUS，退出码 0 才表示全部可直接移植）
  与 `UPGRADE.md`（升级 8 步流程、版本号规则“上游 + .1”、逐条核对表、
  不能移植时的处理：宁可不上新版，也不要上线没打完补丁的版本）。
  已接进 WIRING.md §6 与 AGENTS-hardened.md 更新节。

**扫第六、七、八节未修清单，本轮新修：**

- **C-13 残留（滑动窗口）**：`RateLimiter` 由固定分钟桶改为滑动窗口
  （存每人事件时间戳，只计最近 60 秒）；旧扁平格式文件视为无效
  （不误读），损坏文件仍拒绝。分钟边界 10+10 的翻倍漏洞已修。
- **E-28**：存储格式版本号。审批与待确认绑定记录写 `_format_version: 1`；
  读到更新的版本号时抛 RuntimeError（拒绝误读，不静默兼容）。
- **R5-08**：新增 `access_control.validate_send_path()`：发送文件/图片
  前校验——只允许桥 media/ 目录下的文件，session.json 等凭证与状态
  文件、目录外路径、逃出 media/ 的符号链接一律拒绝。已接进 WIRING.md §1。
- **D-25**：`humanize_reply()` 的代码块按行分段，每段重包 ``` 围栏与
  语言标记，不再整块当一个超大气泡；围栏外文字正常分段。
- **C-19**：新增 `features.voice_message_gate()`：非主人的语音只回固定
  回复，绝不路由给 LLM 或主人数据查询（语音无文字可供关键词检查）。
  已接进 WIRING.md §1 与 AGENTS-hardened.md。语音转写仍不存在
  （上游无 transcri/asr），这是通道限制，不是可修的 bug。
- **B7-12（代码侧）**：新增 `features.touch_lease()`，续租 processing
  文件；不存在时返回 False，不凭空建认领。已接进 WIRING.md §2b。
- **E-14（残留）**：`consume_digest_queue()` 损坏队列不再静默清空，
  改为移到 `digest_queue.json.corrupt-<时间戳>` 备查（与 D-12 一致）。
- **C-18**：锁文件不删是正确的（flock 随进程死亡自动释放）；文档写清
  这一点，并新增 `cleanup_stale_lock()`（仅当 LOCK_EX|LOCK_NB 能拿到
  时才删锁文件，绝不盲删）。
- **文档过期**：WIRING.md §6 与 AGENTS-hardened.md 更新节仍写
  VERSION=1.3.3，已改为 1.3.2.1 并补上 verify/upgrade_porting 步骤。

**测试发现并修复的旧问题（本轮新增）：**

- 旧测试 `test_session_crypto_roundtrip_and_migrate` 用 `{"token": "abc"}`，
  但 `save_session_encrypted` 在 U4-06 后拒绝无 bot_token 的会话；
  该测试之前一直因本机无 cryptography 被跳过，从未跑过。已改为
  `{"bot_token": ...}`。
- 两个新加密测试在系统 Python 上报错而非跳过：`session_crypto` 在模块
  层 import cryptography，测试先 import 模块再判断可用性。已改为先用
  `importlib.util.find_spec` 判断再 import。

### 测试结果（本轮）

- `python3 -m py_compile` 全部我方文件通过（含新增的 3 个模块与测试）。
- 带 cryptography 的 venv：`python3 -m unittest discover -s tests`——
  **104 个测试，104 通过，0 跳过**（80 旧 + 24 新）。
- 系统 Python（无 cryptography）：104 个测试，101 通过，3 跳过
  （3 个加密测试跳过，与改动前一致）。
- 补丁脚本 fail-closed 测试：P19 在假文件上 PATCHED 两条、写备份、
  写后复核通过；第二次运行拒绝（已接线）；未加固输入拒绝且不建备份。

### 仍未修（诚实清单）

- **A-03**：角色隔离信任服务端上报的 from_user_id，协议无发信人签名。
  无法在应用层修；缓解：只认 load_primary_owner_id() 的唯一主号，
  白名单其余成员一律 other，见 WIRING.md §1。
- **V01b（残留）**：hook 脚本本身无 hash；verify_hardening 只在
  hardening_manifest.json 存在时校验 hash，没有 manifest 时只警告。
  缓解：更新后人工对照 hook diff（WIRING.md §6），manifest 由
  hook_hardening.py 生成后妥善保管。
- **V13（残留）**：ILINK_CLIENT 环境变量仍可指向任意可执行文件；
  verify_hardening 只在它指向桥外时报错。缓解：部署时 unset
  ILINK_CLIENT（AGENTS-hardened.md hook 环境变量节）。
- **X-06/D2-13/F1-07**：revoke 仍不完整：revoke_sender() 删掉的
  context_token 会在该人下次发消息时被上游 poll 重建；持久撤销靠
  owner.json 移除 + 取消订阅，缺一不可，且需 worker 按顺序调用并自检。
- **U4-08**：摘要发送无 DND 守门（07:30 摘要本身在 DND 结束时发，
  但发送路径未再校验一次当前时间是否仍在 DND 内）；缓解：cron 只在
  07:30 跑一次，见 WIRING.md §2。
- **X-05/F5-14/F1-20（迁移 TOCTOU）**：migrate_session 在读明文与
  写 .enc 之间有窗口，另一进程同时写明文会丢一次写入；缓解：迁移
  时停桥，迁移完 is_wired() 复核后再删明文。
- **F1-09（残留）**：redact 对带分隔符的手机号仍有残留风险；
  结构化隐私（成绩、日程、地址）靠“不取”而非遮蔽，见 R5-V20。
- **C-16（残留）**：revoke 联动撤销依赖 worker 调用顺序，见上。
- **B02/B03/B04/B08/B10 等第六、七节低优先级项**：账本 24h 语义、
  fcntl 缺失平台、突发合并、冒烟测试、token 1h 窗口等——或已有缓解
  （B03：verify_hardening 在 fcntl 缺失时直接报失败；B08：测试覆盖
  假文件路径），或需上游改动/人工流程，见各节原文，不再重复。
- **P2 未证实**：`idc-\d+\.weixin\.qq\.com` 分支在上游文本中出现 0 次，
  真实登录跳转是否用该主机仍未证实；verify_hardening 只检查白名单
  标记在不在，不证明该主机真实存在。

没有 100% 安全。加固版仍未安装、未运行。

## 第十节：表情包功能（2026-12-07，用户要求暂停安装后新增）

只读查原项目 ilink.py，未运行原项目代码，未安装、登录、扫码。

### 原项目证据（只读文本）
- 上游没有表情/贴纸专属消息类型。`ITEM_TYPE_NAMES = {1: text, 2: image,
  3: voice, 4: file, 5: video}`（ilink.py 约 L101）。
- 图片发送：`ilink.py send-image <to> <ctx> <path>` → `cmd_send_media(..., media_type=2)`，
  上传时 media_type 2 → IMG(1)（`_upload_media`，`getuploadurl` + AES 加密 CDN 上传），
  消息 item 为 `{"type": 2, "image_item": {...}}`（`_media_item`）。
- 100MB 上限：`cmd_send_media` 读文件前校验 `MEDIA_MAX_BYTES`。
- 收到的表情包同样以 image item（type 2）到达，协议里没有办法把表情包
  和普通照片区分开。

### 能发什么 / 不能发什么（诚实说明）
- 能发：本地图片格式的表情包（jpg/png/gif/webp），放在 `data/stickers/`，
  按名字/关键词找，用 `send-image` 当图片发出去。
- 不能发：微信表情商城的付费表情、原生动态表情、任何 iLink 通道不暴露的
  “表情”类型——协议里根本没有这种消息类型。
- GIF 当图片发，微信客户端会不会动起来**未验证**，不要承诺动图效果。
- 收到的表情包只能当图片收，无法自动存进表情包目录（要先经 poll 下载，
  这一步没接线）；加表情目前是手动放文件进 `data/stickers/`，仅主人操作。

### 实现（features.py，新增）
- `sticker_dir()`：`data/stickers/`，数据目录显式传，不靠默认 `./data`。
- `list_stickers()` / `find_sticker()`：按文件名精确 → 子串 → 可选
  `stickers.json` 关键词标签匹配；无该文件也能用文件名匹配。
- `validate_sticker_path()`：必须在 `data/stickers/` 内（解析后校验，
  符号链接逃逸拒绝）、后缀白名单、≤100MB、文件存在。
- `parse_sticker_command()` / `sticker_reply()`：`发表情 <名字>` /
  `表情 <名字>` / `发表情包 <名字>`； bare 命令列出已有表情名。
  这是聊天流程，不是特权快捷指令——在 `handle_quick_command()` 之前
  检查，非主人在聊天里要表情包不被拒绝（表情包不含主人数据）；
  主动推送表情包仍只发主人（`require_push_to_owner`）。
- `sticker_ilink_args()`：拼 `send-image <to> <ctx> <path> [--key ...]`，
  未校验通过的路径抛 ValueError，不发。
- CLI：`features.py --list-stickers <data_dir>` / `--find-sticker <名字> --data-dir <dir>`。
- 测试：`tests/test_hardened.py` 新增 TestStickers，5 个测试（列表/查找/
  标签、路径穿越与坏后缀拒绝、回复流程、ilink 参数拼接），全部通过。
  全量测试 104 → 109 个，109 通过，3 跳过（无 cryptography，和改动前一致）。

### 未修 / 未验证
- GIF 动图在微信客户端是否播放：未验证。
- 收到的表情包自动入库：未实现（需 poll 下载接线）。
- 表情包作为“原生表情”发送：协议不支持，修不了。

## 第十一节：补齐 P20–P22，自检通过（2026-12-07）

背景：接线复查发现 `apply_hardening.py` 只打到 P18
（`HARDENED_PATCHES = "P1-P18"`），而 `verify_hardening.py`
已要求 P1–P22，刚打完补丁的文件自检必败（VERIFY_FAILED）。
本节补齐三条，锚点均以 v1.3.2 原文逐字核对，各恰好出现 1 次。

### P20 — 跨域重定向守卫（高，已修）
- 位置：`ilink.py`，`api()` / 全部 `urllib.request.urlopen()` 调用。
- 证据：urllib 默认跟随 301/302/307，且会把 Authorization
  Bearer token 带到跳转后的 host（R5-06，只管了登录跳转的
  第一跳，没管 urllib 自己的跟随）。
- 修复：在 `BASE_URL` 锚点后插入 `_NoCrossHostRedirect`
  （`urllib.request.HTTPRedirectHandler` 子类）：跳转目标 host
  与原 host 不同时抛 `HTTPError("hardened: cross-host redirect refused")`，
  同 host 放行；并在 import 时 `install_opener(build_opener(...))`，
  覆盖进程内全部 `urlopen()` 调用（api、版本检查、媒体下载、
  登录跳转跟随）。
- 验证：本地 HTTP 服务器实测——跨域 302 被挡（HTTPError），
  同域 302 正常放行；`build_opener` 仍含 HTTP/HTTPS 处理器。

### P21 — 发送账本保留 7 天（中，已修）
- 位置：`ilink.py`，`SEND_LEDGER_TTL = 86400`。
- 证据：账本条目 24 小时后被剪掉，之后用同一个 `--key` 重试
  会生成新 client_id，服务端去重拦不住，可能重发（B02）。
- 修复：改为 `SEND_LEDGER_TTL = 7 * 86400`，与引用缓存 /
  媒体保留期（7 天）对齐。

### P22 — 版本通知不再推送 release notes 原文（中，已修）
- 位置：`ilink.py`，`_update_notify_text()`，`excerpt = body[:800]`。
- 证据：更新通知把发布说明前 800 字原文直接推给微信（A-12），
  可被用来夹带社工诱导。
- 修复：`excerpt = ""  # hardened`，通知只发版本号 + 详情链接，
  请主人到 GitHub 网页看原文。

### 同步与验证（/tmp 原版 v1.3.2 副本实测，未运行桥）
- `apply_hardening.py`：22 条命名补丁 + P9 两条全局替换全部
  PATCHED，0 条 SKIPPED，备份 `ilink.py.bak-hardened` 已生成。
- `python3 -m py_compile` 打好补丁的文件：通过。
- `verify_hardening.py /tmp/verify-bridge`：**VERIFY_OK，退出 0**。
  仅 3 条警告（无 AGENTS.md、无 hook 脚本、无 data 目录——
  都是 /tmp 测试副本里本来就没有的东西，不是失败）。
- 全量测试：`python3 -m unittest discover -s tests`，
  **112 个测试，112 通过，3 跳过**（109 旧 + 3 新 TestP20P21P22；
  3 跳过是无 cryptography 的加密测试，和改动前一致）。
- 测试中发现并修掉 1 个新测试本身的 bug：P20 测试的命名空间
  把 `urllib.request` 当成顶层 `urllib` 传，`urllib.request`
  解析成 `urllib.request.request` 报错；已改传顶层 urllib 包。
  补丁本身没动。
- `HARDENED_PATCHES` 已同步为 `"P1-P22"`（补丁脚本版本提升与
  写盘后校验两处）；`upgrade_porting.py` 与 UPGRADE.md 的 P20
  核对说明已同步为“BASE_URL 锚点 + urlopen 跟随”。
- 仍未修：见第九节清单（A-03、V01b/V13 残留、revoke 不完整、
  U4-08、迁移 TOCTOU 等）。没有 100% 安全。

## 第十二节：持续开发新功能（2026-12-07，用户要求一直开发直到喊停）

原则：质量优先于数量；每个功能单独实现、单独加测试、编译 +
全量测试全过才算完成；失败修不好就回滚。新增功能只动
`features.py` + 测试，不动补丁、接线与权限隔离。

### 第 1 批：倒计时 / 每日一句 / 猜拳
- 倒计时只认真实日期（YYYY-MM-DD、YYYY年M月D日、M月D日、当年已过
  算明年）与两个固定节日（元旦 1/1、圣诞节 12/25）；春节等农历节日
  日期每年不同，桥不编、不猜。测试覆盖今天/过去/非法日期/节日跨年。
- 每日一句按日期定，同一天所有人同一句；猜拳本地随机，无状态。
- 修正记录：初版成语词库（第 2 批）里写了“然然可可”“懈怠”两个
  非成语，已删除，词库只留真实 4 字成语，且测试强制每个词 4 字、
  下家首字等于上家末字。

### 第 2 批：成语接龙 / 猜谜 / 健康小贴士
- 成语接龙只认本地词库，不认识就老实说不认识，不编成语；链到头
  也老实说。猜谜每天固定一题（按日期定），“谜底 X”才能对上，
  不用在桥里存状态。健康小贴士是通用提醒，不是医疗建议。

### 第 3 批：学习打卡 / 每日单词 / 历史上的今天 / 新闻摘要
- 学习打卡是唯一碰主人资料的新功能：日期只记在
  `data/study_checkins.json`（0600、原子写盘），仅主人可写可问，
  非主人问到返回 REFUSAL；同一天重复打卡不重复计，连续天数按
  截止今天的连续天数算，断一天重算。测试覆盖权限、重复打卡、
  连续 3 天与断档。
- 每日单词本地小词库只有 7 个词轮换，诚实说明不是 CET-4 全量词库。
- 历史上的今天、新闻摘要只返回 lookup，worker 必须真的联网查，
  只给标题 + 链接，不编内容、不编日期。

### 第 4 批：歌单推荐 / 生日提醒 / 穿衣建议
- 歌单只推荐歌名（本地小歌单，可按心情 tag 筛），不播放；未知心情
  返回 None，worker 回用法，不编歌。生日提醒只认主人手动写的
  `data/birthdays.json`（{"名字": "MM-DD"}），没文件/格式不对返回空，
  不编生日；仅主人可问，非主人 REFUSAL。穿衣建议是 lookup：
  worker 先查天气再按气温给建议，桥不编气温。
- 跳过未做的：待办提醒/提醒我仍是“未接通”（需要 cron + 落盘提醒，
  动到现有接线，本轮不硬上）；查快递/订票等需要账号 API 的功能
  未做（没有对应连接器，不编接口）。

### 验证
- 每批单独跑 `python3 -m py_compile features.py` + 全量测试：
  第 1 批后 117 个、第 2 批后 120 个、第 3 批后 123 个、第 4 批后
  **126 个，126 通过，3 跳过**（3 跳过是无 cryptography 的加密测试，
  和改动前一致）。无回滚的功能（第 2 批词库问题在测试前已修正，
  不算回滚）。
- 仍未安装、未运行、未登录、未扫码。

## 第十三节：持续开发第 5–8 批（2026-12-07，用户要求继续开发）

原则不变：质量优先于数量；每个功能单独实现、单独加测试、编译 +
全量测试全过才算完成；失败修不好就回滚。新增功能只动
`features.py` + 测试 + 文档（README / WIRING / AUDIT / CHANGELOG），
不动补丁、接线与权限隔离。

### 第 5 批：待办提醒（落盘方案）
- 设计：没有后台定时器——桥不会在到点那一刻自己醒来。提醒只存
  本地 `data/reminders.json`，worker 每次轮询调 `due_reminders()`
  看有没有到点的；worker 没跑，提醒就不会响。这一点在用法说明
  里写明了，不假装“到点一定推”。
- 安全：文件 0600、原子写盘（tmp + fsync + replace）、文件锁防
  并发丢提醒；损坏文件移走备份（`.corrupt-<时间戳>`），不静默清掉。
  仅主人可新增/查看/取消，非主人返回 REFUSAL，不透露提醒内容。
- DND：到点时若在 23:00–07:00，不主动推，只攒进 07:30 摘要队列；
  worker 攒进摘要后才标记已发送。发送时用 `--key reminder-<id>`，
  P21 账本（7 天）可去重；发送失败不标记，下次轮询再试。
- 时间解析：只认阿拉伯数字写法——相对（30分钟后/2小时后）、
  今天/明天/后天 + 几点、YYYY-MM-DD HH:MM、MM-DD HH:MM、只写
  几点（已过算明天）；中文数字、农历、含糊说法（“一会儿”）一律
  不认，返回用法说明。过去的、超过 30 天的拒绝；未发送上限 20 条，
  内容 1–200 字。
- 修正记录：测试初版对“8点吃饭”的期望写错（早上 9 点问 8 点，
  按“已过算明天”应是明天 8 点，代码是对的），已改测试期望，
  补丁本身没动。`handle_quick_command("提醒我 ...")` 也走同一份
  逻辑（兜底），不在别处另写一套解析。
- 接线：见 WIRING.md §1b（轮询调 `due_reminders()` → 发/攒摘要 →
  成功后 `mark_reminders_sent()`）。

### 第 6 批：每日单词扩到 40 个
- 词库从 7 个扩到 40 个 CET-4 常见词轮换，约 40 天才重复；仍不是
  CET-4 全量词库，文档里写明了。例句只用通用句式，不写任何需要
  查证的事实（人名、地名、数字、事件一律不进例句）；测试强制每
  条例句含该词、且不含数字、单词不重复。

### 第 7 批：猜数字 / 真心话 / 抛硬币 / 穿搭颜色
- 猜数字答案按“发消息的人 + 当天”定，同一人同一天答案不变，
  不用在桥里存游戏状态就能对“大了/小了”；猜错时不泄露答案，
  只说大了还是小了。接线务必传真实 sender_id，传空则所有人
  共用当天答案。
- 真心话只出问题、不存答案、不追问；抛硬币本地随机；穿搭颜色
  按日期定，不看天气、不编天气。

### 第 8 批：倒数日列表 / 番茄钟 / 喝水提醒
- 倒数日列表只认主人手动写的 `data/countdown_days.json`
  （{"事件名": "YYYY-MM-DD"}），没文件/格式不对返回空，非法日期
  跳过不猜；仅主人可问。
- 番茄钟只给 25 分钟专注 + 5 分钟休息、4 轮后长休息的方法，桥
  没有后台计时器，绝不假装“到点会叫你”。
- 喝水提醒只是被问到时回一句文案，从不主动推送（没有主动推送
  接线，也不要加）。

### 验证
- 每批单独跑 `python3 -m py_compile features.py` + 全量测试：
  第 5 批后 128 个、第 6 批后 129 个、第 7 批后 131 个、第 8 批后
  **133 个，133 通过，3 跳过**（3 跳过是无 cryptography 的加密测试，
  和改动前一致）。无回滚的功能。
- 仍未安装、未运行、未登录、未扫码。
