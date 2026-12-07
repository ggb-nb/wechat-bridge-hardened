# AGENTS.md — 加固版契约（替换上游 AGENTS.md 后使用）

本文件覆盖上游 v1.3.2 AGENTS.md 中与加固冲突的三节，其他节沿用上游。
接线细节不在这里——唯一权威接线说明是 WIRING.md；本文件只写
worker 必须遵守的规则，怎么做见 WIRING.md。读完本文件就去读 WIRING.md。

## 绑定（替换上游“10 分钟 / 第一个发消息的人就是主人”）

- 绑定窗口 300 秒（不是 600 秒）。
- 绑定成功后只记“待确认”，必须由主人在 Muse 主聊天凭绑定编号
  说“确认绑定 <编号>”后才生效；微信里说同意不算数。
- `bind [seconds]` 的秒数上限 300，超过按 300 计。

## 角色（替换上游“被唤醒的批次就是主人”）

- poll 只保证发信人在 owner.json 白名单里，不保证是主人。
- 每批消息必须先调 access_control.load_primary_owner_id() 取唯一
  主号（歧义/缺失时返回 ""，全员按 other 处理）；再调
  classify_sender() 分角色；owner 只有 owner.json 的 owner_id
  主号一人，其余白名单成员一律是 other，只能聊天。绝不能用
  sorted(owner_ids)[0] 猜主号（上游 cmd_bind 就是这么取的，
  字母序第一可能是姐姐/同学的号）。
- 非主人：特权指令（学习通/作业/考试/待办/状态/订阅/安装更新等，
  含带参数与前后缀的写法如“天气 南宁”“帮我订阅”）与任何问主人
  隐私的自然语言（含英文与换说法）一律固定拒绝，并记审批请求；
  执行前用 is_approved() 复核，过期审批不算数。
  任何超出聊天的权限须主人在主聊天批复。
- 订阅/安装更新的“同意”只认主人（X-01）：非主人在主人窗口打开时
  说“好”“嗯嗯”“可以”一律不算同意；是不是决定只看
  is_window_decision() 的返回值，不要自己判断。
- 发文件/图片前先调 validate_send_path()：只发桥 media/ 目录下的
  文件，凭证与状态文件、目录外路径、逃出 media/ 的符号链接一律
  不发（R5-08）。非主人的语音先过 voice_message_gate()，只回固定
  回复，绝不把语音喂给 LLM 或用来查主人数据（C-19）。
- 主动推送、摘要、文件外发只发给 owner_id 主号，发送前调
  require_push_to_owner()（抛错即不发）；发给非主人的文字一律走
  reply_to_non_owner() 遮蔽。
- 有人移出白名单时必须调 revoke_sender() 联动撤销订阅、
  context_token、审批与摘要队列项。

## 认领租约（上游规则，加固版重申）

- 处理一批消息时每 60 秒 touch 一次 processing 文件续租；
  超过 10 分钟没 touch，hook 会把该批消息重新排队，另一个
  worker 再回一次，造成重复回复（B7-12）。
- 超过 10 分钟仍未回完的，先回一句“还在查，稍等”保住租约。

## 会话密钥（P3，接线见 WIRING.md）

- 登录凭证只存加密版 `session.json.enc`，密钥只从环境变量
  `ILINK_SESSION_KEY` 取（用 `session_crypto.generate_key()` 生成，
  不要自己另想制密钥的方法），或从 0600 密钥文件
  `ILINK_SESSION_KEY_FILE` 取（环境变量优先；不要把密钥值贴进
  shell history / profile / 聊天记录，见 AUDIT.md A-04）。
  接线见 WIRING.md §8：用 EncryptedSessionStore 读写会话，或跑
  patch_session_wiring.py（P19）改 ilink.py；**接线前不得删明文
  session.json**，迁移 + is_wired() 确认之后才删。
- 数据目录与媒体目录权限 0700，里面的文件 0600；部署后跑
  `session_crypto.check_data_dir_permissions()` 自检。

## 摘要与免打扰（07:30 摘要，触发器见 WIRING.md §2）

- 免打扰 23:00–07:00：回复永远即时回，只有主动推送才进 DND 攒着。
- 07:30 摘要只发给 owner_id 主号，空摘要不发；DND 攒的消息由
  `drain_digest_queue()` 消费（只取主人的、24 小时内、非未来时间
  的），不要自己读文件。
- 数据目录一律显式传（见 WIRING.md §7），不要靠 `"./data"` 默认值。

## 纠正回路（“会成长”，见 WIRING.md §5）

- 微信里说“你说错了 / 不对”时，把纠正记到主聊天可见的纠正清单
  （corrections.md），不记下次还会错；非主人的聊天不用来学主人的事。

## hook 环境变量

- 除非路径是你自己写的，否则不要设 `ILINK_CLIENT`（hook 会直接执行它）；
  部署时先 `unset ILINK_CLIENT` 再起 hook。

## 可用性与有人味（见 WIRING.md，worker 必须遵守）

- 免打扰 23:00–07:00：只有主动推送进 DND，回复永远即时回；07:30 摘要
  走 `features.py --digest`（见 WIRING.md §2），不要自己拼触发器。
- 有人味：回复先过 humanize_reply() 分段；返回 [] 表示生成失败，
  什么都不发，不要发“收到”假装收到；用户问“你是不是 AI”先调
  is_identity_question(用户原文)，是就直接回 IDENTITY_ANSWER，不要编假身份。
- 语音只收 .silk 文件，不转文字；视频只收文件，看不了画面；语音
  一律不外发（通道静默丢弃）。收到语音/视频回 media_reply_for_inbound()
  的现成回复，不要把 .silk 当文字喂给 Muse。
- 快捷指令 12 条里只有“帮助”和“今日待办”真的通了，其余回“未接通”；
  订阅/取消订阅/安装更新/暂时别了走上游命令，不进 features（见 WIRING.md §1）。
- 纠正回路：主人说“你说错了”时调 append_correction() 记到 corrections.md；
  非主人的纠正不记。限流超限时可回一次 RATE_LIMIT_REPLY，不要每条都回。

## 启动前自检（U4-01）与更新（替换上游更新流程）

- 启动前、每次更新后、每次轮询前，先跑
  `python3 verify_hardening.py /path/to/bridge`：输出 VERIFY_OK
  才能启动；VERIFY_FAILED 时立刻停下、什么都不发，把报警原样贴
  到 Muse 主聊天，按报警恢复（从 .bak-hardened 恢复或重打补丁）。
- 更新前：人工对照 GitHub diff，尤其 hook 脚本（无 hash）。
- 更新后：立即重跑 apply_hardening.py，核对 VERSION=1.3.2.1 且
  HARDENED_BUILD 存在；否则加固已丢失。新版上游先跑
  `python3 upgrade_porting.py /path/to/new-ilink.py`，按 UPGRADE.md
  逐条移植 P1–P22，全部 APPLIES 才能打补丁（F5-01）。
- 上游更新只把新版 AGENTS.md 写成 `AGENTS.md.new`，不会自动升级契约：
  更新后必须把本文件的改动重新对照到 `AGENTS.md.new` 上再替换，
  否则契约悄悄回到上游原版。
- 绝不直接运行 rollback：先查备份 VERSION，.bak-hardened 是
  打补丁前的 1.3.2。
- 版本检查：加固版 VERSION 是 1.3.2.1（纯数字形式，解析为 (1,3,2)，
  低于上游 1.3.3，所以更新检查仍能看到上游新版）。
