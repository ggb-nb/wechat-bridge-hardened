# 接线清单（WIRING）— 否则功能不生效

上一轮审计把“写了模块”等同于“修好了”，这是错的（R5-U01/B11/V18）。
本文件是唯一权威接线说明：没按这里接，功能就不算交付。

## 0. 启动前必做：自检（U4-01）

桥启动前、每次 `update-to` 后、每次轮询前，先跑：

```
python3 verify_hardening.py /path/to/bridge --data-dir /path/to/data
```

- 输出 `VERIFY_OK` 才能启动。输出 `VERIFY_FAILED` 时：**立刻停下，
  什么都不发**，把打印的报警原样贴到 Muse 主聊天，按报警里的恢复
  方法做（从 `ilink.py.bak-hardened` 恢复或重打补丁），再跑一次自检，
  全部通过再启动。自检是只读的，不执行桥代码。
- 自检查：VERSION == 1.3.2.1、HARDENED_BUILD / HARDENED_PATCHES
  标记、关键补丁特征（P1 hash 强制、P2 重定向白名单、P6 媒体域名
  白名单、P18 tag 白名单、P20 跨域跳转、P21 账本 7 天、P22 摘要
  不推 release notes）、AGENTS.md 是否还是加固版契约、hook 脚本
  H1 脱敏标记与 manifest hash、数据目录权限、ILINK_CLIENT 是否指
  向桥外、fcntl 是否可用。警告（会话未接线加密、旧 chatlog 超 90
  天、无备份）不拦启动，但必须让主人看到。
- 备份只留最新一份：`python3 verify_hardening.py /path/to/bridge --prune-backups`
  （B09；自检没通过时拒绝清理，免得毁掉回滚路径）。

## 1. 每条微信消息的必经流程（worker / hook）

```
收到一批消息（poll 输出）
  → owner_id = access_control.load_primary_owner_id(data_dir)；为空或
      validate_owner_config() 报歧义时，全员按 other 处理，主人功能停用
  → 对每条消息：role = access_control.classify_sender(from_user_id, owner_id)
  → handle_for_role_with_windows(text, role, from_user_id, data_dir)：
      非主人 + 精确特权指令 → 固定拒绝，并 record_approval(data_dir, sender, cmd)
      记审批请求；非主人 + 隐私提问（关键词意图，如“他电话多少”）
      → 只固定拒绝，不记审批请求（D-09：提问不是权限申请，记了
      只会给主聊天添待办）；执行前用 is_approved(data_dir, sender, cmd)
      复核，过期不算数
  → 订阅/安装更新的“同意”只认主人（X-01）：裸肯定词（“好”“嗯嗯”
      “可以”）或特权词是不是一次决定，一律以
      access_control.is_window_decision(text, role, from_user_id, data_dir)
      为准——它只在主人 + 主人自己的窗口打开时返回 True；非主人在
      主人窗口打开时说“好”也返回 False，绝不能当成主人同意。
      怀疑撞窗口时调 non_owner_affirmative_in_owner_window() 记日志。
      审批编号只在主聊天发给主人，微信里永远不发编号
  → RateLimiter(data_dir).allow(sender, role)：超限不处理；限流文件损坏时拒绝；
      超限时可回一次 features.RATE_LIMIT_REPLY，不要每条都回（D-13）
  → 若是上游精确指令（订阅 / 取消订阅 / 安装更新 / 暂时别了）：
      主人走上游命令（subscribe / unsubscribe / version-check 后 update-to，
      安装更新前先人工对照 diff），不进 features；features 对这三条回
      “未接通”只是兜底（D-06）。非主人在上一步已被拒绝，不会走到这里
  → 若是表情包命令：先调 features.sticker_reply(text, data_dir, role)，
      它在 handle_quick_command() 之前检查。“发表情 <名字>”是聊天，
      不是特权指令：非主人也可以在聊天里收到一张表情（表情包不含
      主人数据）；返回 {"kind": "send_image"} 时 worker 用
      features.sticker_ilink_args(path, to, ctx, key="sticker-<名字>")
      拼 send-image 命令发出去（回复模式）。主动推送表情包仍只发
      主人（先调 require_push_to_owner()）。加表情是手动放文件进
      data/stickers/，仅主人操作；收到的表情包不会自动入库。
  → 若是查梗 / 好玩实用命令：先调 features.meme_reply(text)，再调
      features.handle_fun_command(text, sender_id, data_dir, sender_role=role)，
      两者都在 handle_quick_command() 之前检查。查梗与掷骰子、猜拳、
      成语接龙、猜谜、每日一句、健康小贴士、每日单词、歌单推荐等是
      普通聊天，非主人也能用；其中 lookup 类（天气/查词/翻译/查梗/
      历史上的今天/新闻/穿衣）只返回 {"kind": "lookup", ...}，worker
      必须真的去联网查，查不到就说查不到，绝不编数据。学习打卡、
      生日提醒、提醒、倒数日是仅主人的：handle_fun_command 里
      sender_role != "owner" 时返回 {"kind": "refused"}，不透露任何
      主人资料。提醒的完整接线见 §1b；猜数字务必传真实 sender_id
      （答案按人+当天定，传空则所有人共用当天答案）；真心话只出
      问题不存答案；番茄钟只给方法、没有后台计时；喝水提醒只在被
      问到时回，绝不主动推。
  → 若是快捷指令：handle_quick_command(text, data_dir, sender_role=role)
      （带参数也按首词分发；非主人一律固定拒绝）
  → 若是一般聊天：先调 features.is_identity_question(用户原文)，问
      “你是不是 AI”就直接回 IDENTITY_ANSWER，不要编假身份（D-20）；
      否则 Muse 生成回复 → humanize_reply(回复) 分段；返回 [] 表示
      生成失败，什么都不发、记日志，不要发“收到”假装收到（D-03）
  → 收到语音 / 视频时：调 features.media_reply_for_inbound(item_type)
      回现成诚实回复；不要把 .silk 发给 Muse 当文字读（D-19）。
      非主人的语音一律先过 features.voice_message_gate(role)：它
      返回固定回复（“收到，我听不了语音”），绝不把语音路由给 LLM
      或任何主人数据查询（C-19：语音没有文字可供关键词检查）
  → 每气泡独立 --key <message_id>-1/-2/-3，气泡间停 1-2 秒并刷新 typing
      （`ilink.py typing <to> start`，发完 `stop`）（D-24）
  → 发给非主人前：reply_to_non_owner(文本)（遮手机号/座机/邮箱/学号/证件号/
      微信号）；文件/图片/主动推送前先调 require_push_to_owner(to, owner_id)，
      抛错即不发；主动推送只发给 owner_id 主号；语音不外发，
      features.can_send("语音") 恒为 False，通道会静默丢弃（D-19）。
      每次发文件/图片前先调 access_control.validate_send_path(path, data_dir)
      （R5-08）：只允许桥 media/ 目录下的文件，session.json 等凭证与
      状态文件、目录外路径、逃出 media/ 的符号链接一律拒绝
  → 有人从白名单移除时：revoke_sender(data_dir, sender_id) 联动撤销订阅、
      context_token、审批与摘要队列项；只改 owner.json 不算撤销完。
      注意：revoke 删掉的 context_token 会在该人下次发消息时被上游
      poll 重建，持久撤销靠 owner.json 移除 + 取消订阅，缺一不可
      （见 AUDIT.md C-16 未修部分）。
```

**禁止的捷径**：不要信任上游 AGENTS.md 的“被唤醒的批次就是主人”
那句话。姐姐/同学在 owner.json 里时，那句话是假的。

## 1b. 待办提醒的轮询接线（第 5 批）

- 提醒没有后台定时器：桥不会在到点那一刻自己醒来。worker 每次
  poll（轮询）时调一次 `features.due_reminders(data_dir, now)`，
  返回 `{"due_now": [...], "due_dnd": [...]}`（按 23:00–07:00 分）。
- `due_now` 里的每条：先调 `require_push_to_owner()`，再用上游
  proactive 发给主人，`--key reminder-<id>`（P21 账本 7 天去重）；
  发成功后调 `features.mark_reminders_sent([id], data_dir)`。
  发送失败不要标记，下次轮询再试。
- `due_dnd` 里的每条：不要半夜推。调 `features.queue_for_digest()`
  把提醒文本攒进 07:30 摘要队列，攒进队列后再调
  `mark_reminders_sent()`（已进摘要即算已处理，不重复攒）。
- 提醒文件是 `data/reminders.json`（0600、原子写盘、文件锁），
  损坏时自动移走备份（`.corrupt-<时间戳>`），不静默清掉。
  新增/查看/取消一律仅主人，非主人返回固定拒绝。
  `handle_quick_command("提醒我 ...")` 也走同一份逻辑（兜底），
  不要在别处另写一套提醒解析。

## 2. 07:30 摘要（触发器）

- 外部 cron 每天 07:30（Asia/Shanghai）运行一次（D-15，可直接抄，
  `<owner_id>` 换成 load_primary_owner_id() 取到的唯一主号，
  `/path/to/bridge` 换成桥所在目录；digest_sections.json 由 Muse
  在主聊天维护，格式 `{"学习": "...", "生活": "..."}`，缺文件等于空摘要）：
  ```
  TZ=Asia/Shanghai
  30 7 * * * cd /path/to/bridge && export TZ=Asia/Shanghai ILINK_DATA_DIR=/path/to/data && D=$(mktemp /tmp/digest-XXXXXX) && chmod 0600 "$D" && trap 'rm -f "$D"' EXIT && python3 features.py --digest data/digest_sections.json --queue data/digest_queue.json --owner <owner_id> > "$D" && python3 ilink.py proactive <owner_id> - --key digest-$(TZ=Asia/Shanghai date +\%Y-\%m-\%d) < "$D" && python3 features.py --clear-queue data/digest_queue.json  # U4-03/D2-06/F1-06: 0600 mktemp, trap 删除, TZ 日期, 显式数据目录
  ```
  features.py 空摘要时退出 1、无 stdout，`&&` 链停住，什么都不发。
  系统时区不是 Asia/Shanghai 时必须写 `TZ=Asia/Shanghai`，否则
  07:30 会跑偏（cron 按系统时区跑）。
- 顺序只有一种（D-17）：drain（--queue 在内部消费）→ build →
  require_push_to_owner() → send（带 --key digest-YYYY-MM-DD）→
  发送成功后再 --clear-queue。不要“发完再 consume”——drain 内部
  已经消费了，再调一次只是空操作。drain 后、发送前进程崩了，夜里
  攒下的消息会丢（队列已清、摘要文本只在内存/临时文件里）；发送
  失败时用同一份摘要文本重试，不要重新 drain。
- 空摘要（build_digest 返回 ""）今天不发，不得发空白消息。
- DND 内攒的消息走 queue_for_digest() 写进 digest_queue.json
  （只攒主人的，非主人的不入队），07:30 由 drain_digest_queue()
  消费：只取 to == owner_id、role == "owner"、24 小时内的条目，
  过期与他人的条目直接丢弃；发送前再调 require_push_to_owner()。
- B7-07：drain 内部已经调 consume_digest_queue() 清空队列；队列
  损坏时 drain 返回 []，当天摘要不含夜里消息，改人工处理，不要
  直接重发队列。

## 2b. 长耗时回合的租约续期（B7-12）

- 上游 hook 会回收超过 10 分钟没 touch 的认领（processing 文件
  ctime 超 10 分钟即视为死亡 worker），把该批消息重新排队；
  另一个 worker 会再回一次，造成重复回复。
- 处理一批消息超过 60 秒时，每 60 秒 touch 一次 processing 文件
  续租；读长文件、长生成、发前复查期间都不能停。续租用
  features.touch_lease(processing_path)（B7-12 代码侧），它只
  touch 存在的文件，不存在时返回 False，不会凭空建一个认领。
- 超过 10 分钟仍未回完的，先回一句“还在查，稍等”保住租约，
  再继续，不要硬撑到被回收。

## 3. 免打扰

- 回复永远即时回，只有主动推送才进 DND。
- 07:00–07:30 空档：摘要只含 DND 内攒下的，不含 07:00 后已推送的。
- 没有紧急通道（明确写死，不假装有）。

## 4. 绑定二次确认

- bind 成功后只记“待确认”，worker 立即调
  record_pending_binding(编号, 主号) 登记这次签发的编号（有效期
  1 小时）；主人在主聊天凭编号说“确认绑定 <编号>”后，
  confirm_binding() 只认登记过、未过期、未使用的编号，否则返回
  False，worker 用 is_binding_confirmed() 查到确认后 owner.json
  才生效。没登记过的编号永远确认不了（见 AUDIT.md A 组落实
  E-18 前半部分；C-12 说的“无法复核上游 bind_state.json”仍成立，
  但签发登记是我们自己记的，不依赖上游）。
- 确认是单文件原子写（X-04）：确认只改 pending_bindings.json
  里那条记录的状态（pending → confirmed），没有第二个确认文件；
  中途崩溃要么没确认（可再确认一次），要么已确认，不会永久卡死。
  过期未确认的记录用 prune_pending_bindings() 定期清理；旧版写
  的 binding_confirmations.json 只读不写，升级后已确认的绑定不丢。
- 微信里说同意不算数。
- 不要把绑定编号发在微信里，也不要用可猜的编号（如时间戳）。

## 5. 纠正回路（“会成长”）

- 微信里说“你说错了 / 不对”时，worker 把纠正记到主聊天可见的
  纠正清单（corrections.md），不记则下次还会错；用
  access_control.append_correction(data_dir, sender_id, text, role)
  落盘，只有主人的纠正才记，非主人的不记（D-26）。
- 非主人的聊天不用来学主人的事。

## 6. 更新后必做

- 每次上游 `update-to` 后：先跑 `python3 verify_hardening.py
  /path/to/bridge`（U4-01）确认加固是否还在；没通过就按报警恢复，
  不要直接启动。然后重跑 apply_hardening.py，核对 VERSION=1.3.2.1
  且 HARDENED_BUILD 存在；hook 脚本人工对照 diff（无 hash）。
  新版上游不能直接重打旧补丁：先跑 `python3 upgrade_porting.py
  /path/to/new-ilink.py`，按 UPGRADE.md 逐条移植 P1–P22（F5-01），
  全部 APPLIES 才能打补丁，否则不要上线。
- 上游更新不会自动升级契约：它只把新版 AGENTS.md 下载成部署目录
  里的 `AGENTS.md.new` 备查。更新后必须把 AGENTS-hardened.md 的改动
  重新对照到 `AGENTS.md.new` 上（绑定 300 秒、角色隔离、更新流程
  三节），确认无误再替换 AGENTS.md；否则契约悄悄回到上游原版，
  而 ilink.py 的补丁还在——代码与契约就脱节了。
- 绝不直接运行 `rollback`：先查备份 VERSION，.bak-hardened 是打补丁
  前的 1.3.2，恢复它等于抹掉全部加固。

## 7. 数据目录：必须显式传，不要靠默认

- 数据目录就是上游 ilink.py 的 BRIDGE 目录（默认 `./data`，可用
  `ILINK_DATA_DIR` 环境变量改）。worker、hook、cron 调
  `RateLimiter` / `handle_quick_command` / `record_approval` /
  `queue_for_digest` 时，一律显式传这个目录，不要依赖各模块的
  `"./data"` 默认值：默认值是按调用进程自己的当前目录解析的，
  hook、cron、worker 的当前目录不一样时，各自会用上不同的
  rate_limit.json / todo_today.txt，限流与待办就各算各的。
- `RateLimiter()` 与 `handle_quick_command()` 不传目录时，会先读
  `ILINK_DATA_DIR` 再回退到 `./data`；但这只是兜底，部署时仍以
  显式传参为准。

## 8. 会话加密接线（D2-01）

- 加密模块 `session_crypto.py` 本身不是接线：上游 ilink.py 的
  load_session()/save_session() 只读写明文 session.json，加密
  文件没人读就等于没加密。接线分两步，二选一：
  1. **推荐（worker 代码里）**：只用
     `session_crypto.EncryptedSessionStore(data_dir)` 读写会话：
     `load()` 只读 session.json.enc，缺密钥/损坏时抛错，绝不回落
     明文；`save()` 只写 .enc，空会话或无 bot_token 拒绝保存。
  2. **补丁（改 ilink.py）**：在已加固的 1.3.2.1 文件上跑
     `python3 patch_session_wiring.py /path/to/ilink.py`（P19），
     它把 load/save_session 换成加密版，锚点不符时拒绝，不写盘。
- 顺序铁律：**接线前不得删明文**。先跑 `migrate_session()` 把
  明文 token 迁进 .enc，再用 `EncryptedSessionStore.is_wired()`
  确认能读回，确认之后才删 session.json。接线前删明文等于登出。
- 接线后 verify_hardening 会报“明文仍在”警告，直到明文删掉为止；
  只剩 .enc 且 is_wired() 为真才是接线完成。
- 密钥只从环境变量 `ILINK_SESSION_KEY` 或 0600 密钥文件
  `ILINK_SESSION_KEY_FILE` 取；丢了密钥等于丢了登录，要重新扫码。
