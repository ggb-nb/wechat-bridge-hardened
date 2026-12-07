# wechat-ilink-muse-bridge — 加固升级版 1.3.2.1（hardened）

基于原项目 v1.3.2（MIT），只读文本检查后做的加固，不改收发消息主流程。
**状态：未安装、未运行。** 先看完改了什么，再决定装不装。
版本号是 `1.3.2.1`（解析为 (1,3,2)，低于上游 1.3.3，所以更新检查仍能
看到上游新版；不要写成 `1.3.3`，那会与上游下个版本正面碰撞、永久收
不到更新；加固标记是单独的 `HARDENED_BUILD` 常量）。

原项目：https://github.com/gfydfhcf/wechat-ilink-muse-bridge
审计报告：[AUDIT.md](sandbox://workspace/wechat-bridge-hardened/AUDIT.md)（290 项问题，逐条有位置和证据）
接线清单：[WIRING.md](sandbox://workspace/wechat-bridge-hardened/WIRING.md)（功能不接线就不生效，先读这份）
加固版契约：[AGENTS-hardened.md](sandbox://workspace/wechat-bridge-hardened/AGENTS-hardened.md)（替换上游 AGENTS.md 后使用）
变更记录：[CHANGELOG.md](sandbox://workspace/wechat-bridge-hardened/CHANGELOG.md)（每次改了什么、为什么）
升级移植：[UPGRADE.md](sandbox://workspace/wechat-bridge-hardened/UPGRADE.md)（上游出新版时逐条移植 P1–P22）

## 审计结果速览（五轮反复检查 + 各组复查 + 补漏洞专项后）

- 发现 290 项问题：上一轮 24 项（漏洞 14 项，上一轮误写成 13 项，
  已更正；bug 10 项）+ 五轮新增独立问题 62 项 + B 组功能正确性
  复查新增 14 项 + C 组隐私与权限复查新增 19 项 + E 组可维护与
  升级复查新增 30 项（E-01–E-30，见 AUDIT.md 第七节 E 组一节）
  + D 组可用性与有人味复查新增 26 项（D-01–D-26，见 AUDIT.md
  第七节 D 组一节）+ A 组安全方面复查新增 12 项（A-01–A-12，
  见 AUDIT.md 第七节 A 组一节）+ 终极复查新增约 103 项独立问题
  （见 AUDIT.md 第八节）
- 补丁脚本自动修：P1–P22（含新增 P20–P22），失败不写盘、失败不留
  备份、写盘后重读校验、版本号 1.3.2.1 + HARDENED_BUILD 标记
  + HARDENED_PATCHES（P1-P22）记录；补丁脚本与新模块现有 104 个
  测试（带 cryptography 的环境里 104 通过；无 cryptography 的机器
  上 3 个加密测试跳过）。另有 `verify_hardening.py` 运行时自检
  （启动前必跑，见 WIRING.md §0）与 `patch_session_wiring.py`
  （P19 会话加密接线，见 WIRING.md §8）
- 我方新代码修：约 38 项；部分修：约 8 项；未修：约 16 项，
  每项在 AUDIT.md 第六节里都写了原因和缓解办法；E 组 30 项里
  修 21 项、部分修 5 项、未修 4 项，见 AUDIT.md 第七节
- **最重要的一条更正**：上一轮把“写了模块”等同于“修好了”是错的。
  角色隔离、限流、审批、摘要、快捷指令这些功能在代码里是孤儿函数，
  没有调用方就不生效。接线方法见 WIRING.md，部署时必须按那份接，
  否则防线不存在。
- **没有 100% 安全。** 以上只是堵住已发现的口子。

## 新发现的漏洞 / bug（历轮审计）

最早一轮在原来 5 条之外找到 9 条（V04、V06、V07、V08、V10、V12、
B01、B06、B07），五轮复查又找到 62 条（R5-01–R5-70），E 组
可维护与升级复查又找到 30 条（E-01–E-30）。三张表都在 AUDIT.md
第六、七节里，逐条有位置、严重程度和修复状态；不要只看下面
的旧表——它只记了第一轮的 9 条，现在已经过时。

## 改了什么（安全补丁）

### P1. 自动更新：无 hash 就拒绝装
原：发布说明里没贴 `ilink.py sha256` 时，警告一声照样装。
改：没 hash 直接 `UPDATE_FAILED:verify:hash_missing`，不装。
只认 Release tag，不认任意链接，不降级。
未修：更新里的 hook 脚本仍只有 `bash -n` 检查，没有 hash（V01b），更新前手动对照 diff。

### P2. 登录跳转：只跟腾讯域名
原：`_follow_login_redirect` 绝对地址直接跟。
改：只允许 `ilinkai.weixin.qq.com`，其他域名直接返回 `{}`，不发请求。

### P3. 登录凭证：加密存放 + 权限自检
原：`session.json` 明文 token，只靠 0600 权限；数据目录默认模式，二维码图片默认 0644。
改：新增 `session_crypto.py`，Fernet 加密后存 `session.json.enc`，
密钥从环境变量 `ILINK_SESSION_KEY` 取；新增 `check_data_dir_permissions()`
和 `secure_delete_plaintext_session()`；补丁 P3b 把数据目录改成 0700，
二维码文件改成 0600。
**注意：加密存放是手动接线步骤，补丁脚本不会自动改
`save_session/load_session`，旧明文文件必须手动删掉才算彻底。**

### P4. 绑定窗口：5 分钟 + 主聊天二次确认
原：`BIND_DEFAULT_SECONDS = 600`，第一个发消息的人就是主人。
改：改成 300 秒；绑定成功后只记为“待确认”，必须在 Muse 主聊天里说“确认绑定”才生效，
微信里说再好听也不算。二次确认由 `access_control.py` 的审批规则执行。

### P5. 媒体后缀白名单
原：文件后缀直接取对方发来的文件名，可带 `/`、`..`，能写到媒体目录外。
改：只认 `jpg jpeg png gif webp mp4 mov mp3 silk pdf doc docx xls xlsx ppt pptx txt zip`，
其他一律存为 `.bin`。

### P6. 媒体下载地址白名单（新增）
原：`full_url` 是什么就请求什么。
改：只允许 `novac2c.cdn.weixin.qq.com` 和 `ilinkai.weixin.qq.com`。

### P7–P13. 其他新增补丁
- P7：登录验证码 URL 编码，防参数注入。
- P8：`api()` 响应上限 10MB，防内存撑爆。
- P9：client_id、文件名等安全随机数改用 `secrets.randbits()`。
- P10：引用缓存保留期 30 天 → 7 天，上限 10000 → 2000 条。
- P11：去重上限 500 → 5000 条，少重复回复。
- P12：`health` 不再把 poll.log 尾巴（可能含消息原文）打出来。
- P13：媒体下载先校验 HTTP 状态码，非 200/206 不读 body。

## 权限隔离（用户硬性要求，最重要的一条）

原项目的问题（AUDIT.md V10）：`cmd_poll()` 只查白名单成员关系，
姐姐、同学一旦进了 `owner.json`，在代码里就和主人权限相同。

加固版的做法（`access_control.py`，我方新代码）：

- 角色只有两种：`owner`（绑定的那一个微信号）和 `other`（其他所有人）。
- 其他人**只能聊天**，不能用任何快捷指令里要查主人数据的功能，
  不能调工具、不能改设置、不能让 Muse 主动推送。
- 其他人问起主人的事（课程、成绩、作业、电话、邮箱、学号等），
  固定回：“这个我不能说，你直接问他本人。”不透露、不暗示、不编。
- 其他人要任何超出聊天的权限，先停下，在 Muse **主聊天**里问主人批复，
  主人没说同意就不做；微信里说同意不算数。
- 发给非主人的文字先过 `redact_for_non_owner()`，遮手机号、邮箱、学号、证件号。
  这只是安全网，主要防线是：**根本不给非主人取主人数据**。
- 限流：主人 30 条/分钟，其他人 10 条/分钟。

## 新增功能（实用性）

见 `features.py` / `access_control.py`，都是独立小功能，不动核心收发：

1. **免打扰时段**：23:00–07:00，微信主动推送只攒着不发，早上 07:30 一次性发摘要。
   摘要触发要自己设 cron（见 WIRING.md §2 的 `features.py --digest` 命令行），
   不设就不会自动推。
2. **快捷指令**：12 条里只有 `帮助` 和 `今日待办` 真的通了；
   学习通进度 / 东南亚 / 查作业 / 考试倒计时 / 天气 / 提醒我 / 状态
   都还是“未接通”，在主聊天问才行；订阅 / 取消订阅 / 安装更新
   走上游命令，不进 features。非主人只能用 `帮助`，其余一律拒绝。
3. **每日 07:30 摘要推送**：`build_digest()`，学习 + 生活两段，
   内容由 Muse 在主聊天写进 digest_sections.json，cron 每天 07:30 调
   `features.py --digest` 生成、再走 proactive 推；不设 cron 就不会推。
   非主人永远收不到摘要。
4. **自主聊天、有人味**：先给结论再说细节，长句拆短句，说大白话；
   拆成短气泡（短回复 ≤3 条，长内容为保内容可超 3 条，每条 ≤300 字）；
   禁掉“作为 AI”“很高兴为您服务”这类 AI 味表达。
   能做到很像人，但没法保证 100% 看不出来是 AI。
5. **会成长**：插件代码本身不会自己学习。成长靠三件事——
   主聊天的长期记忆、你每次纠正我、手动给插件打补丁。
   别人的聊天不会用来学你的事。
6. **学习通进度提醒**：你在 Muse 主聊天里说“学习通进度”，
   Muse 查完进度后走主动推送发到微信，不用你再开 App 看。
   （微信里发“学习通进度”还是“未接通”；主聊天查询与推送的
   调用链尚未接成现成函数，见 WIRING.md。）
7. **表情包**（2026-12-07 新增，安装已暂停后加的功能）：
   微信里发“发表情 开心”就发那张表情；只发“发表情”就列出已有的
   表情名字。表情包存在 `data/stickers/` 里（jpg/png/gif/webp），
   按名字或关键词找，加表情是手动放文件进去，仅主人操作。
   **限制（诚实说明）**：表情包是当图片发的，不是微信表情商城的
   原生表情——原项目里根本没有表情专属的消息类型，只有
   text/image/voice/file/video 五种；付费表情、原生动态表情发不了，
   GIF 当图片发、动不动起来没验证过；收到的表情包也无法自动存进
   表情包目录。实现与测试见 `features.py` 与 AUDIT.md 第十节。
8. **好玩实用**（2026-12-07 持续开发，第 1–2 批）：
   `掷骰子` / `帮我选 火锅 烧烤` / `今天吃什么` / `今日运势`
   （同人同天同结果）/ `讲个冷笑话` / `夸夸我` / `早安` / `晚安` /
   `倒计时 2026-12-25`（只认真实日期，元旦/圣诞节两个固定节日；
   春节等农历节日不编）/ `每日一句`（每天固定一句）/
   `石头剪刀布 石头` / `成语接龙 一心一意`（只认本地词库里的真成语，
   不认识或链到头就老实说）/ `猜谜` + `谜底 X`（每天固定一题）/
   `健康小贴士`（通用提醒，不是医疗建议）。
   `天气 南宁` / `查词 crush` / `翻译 hello` / `查梗 哈基米`
   交给 worker 联网查，桥不编数据。实现与测试见 `features.py`
   与 AUDIT.md 第十二节。
9. **持续开发第 5–8 批**（2026-12-07）：
   `提醒我 明天8点 背单词`（仅主人，落盘 `data/reminders.json`，
   0600、原子写盘；到点由轮询检查后推送，23:00–07:00 只攒进
   07:30 摘要；发送失败不标记，下次轮询再试）/ `我的提醒` /
   `取消提醒 背单词` / 每日单词扩到 40 个 CET-4 常见词轮换 /
   `猜数字`（按人+当天定答案，不存状态）/ `真心话`（只出问题，
   不存答案）/ `抛硬币` / `今日穿搭颜色`（按日期定，不看天气）/
   `倒数日`（仅主人，手动写 `data/countdown_days.json`）/
   `番茄钟`（只给 25+5 分钟方法，没有后台计时）/ `喝水提醒`
   （被问到才回一句，从不主动推）。实现与测试见 `features.py`
   与 AUDIT.md 第十三节。

## 怎么用这个加固版

1. 先在电脑 / 云电脑上拉一份原项目 v1.3.2（不要直接覆盖正在跑的桥）。
2. 把本目录的文件拷进去：`apply_hardening.py`、`hook_hardening.py`、
   `session_crypto.py`、`features.py`、`access_control.py`，以及
   契约与接线文件 `AGENTS-hardened.md`、`WIRING.md`、`CHANGELOG.md`
   和 `tests/`（只拷 5 个 .py 文件会丢契约和接线说明，等于没加固）。
3. 运行补丁脚本（只改文本，不联网、不运行桥）：
   ```
   python3 apply_hardening.py /path/to/wechat-ilink-muse-bridge/ilink.py
   python3 hook_hardening.py /path/to/wechat-ilink-muse-bridge/examples/muse-hook/ilink-watch.sh
   ```
   脚本会先在内存里打好全部补丁，成功后才备份、写盘、重读校验，
   逐条报 `PATCHED` / `SKIPPED`。
   有任何一条 SKIPPED 都先停下来，别装；失败时原文件不动，也不留备份。
4. 设置密钥再登录（用 `session_crypto.py` 里唯一的制密钥方法，
   不要自己另想一种）：
   ```
   export ILINK_SESSION_KEY=$(python3 -c "from session_crypto import generate_key; print(generate_key())")
   ```
   密钥自己存好，丢了就得重新扫码。不要把密钥放进数据目录。
   密钥也不要写进 shell history / profile、不要贴进聊天记录：
   环境变量会被 hook 脚本与全部子进程继承（见 AUDIT.md A-04）。
   不想走环境变量时，用 `ILINK_SESSION_KEY_FILE=<0600 密钥文件路径>`，
   密钥只放文件里，文件权限须为 0600。
5. 按原项目流程扫码、绑定（5 分钟内发消息 + 主聊天确认），再起轮询。
6. 只用 Muse hook 驱动，不要用 `daemon.py` 做生产驱动
   （daemon 是示例驱动，锁在无 fcntl 时会失效，见 AUDIT.md B03/B04）。

## 修不掉的

- 媒体加密 AES-ECB 是腾讯协议定的，改不了。
- 没有 TLS pinning，CA 被攻破时 Bearer token 可能被截获；自己加 pinning 会在换证书时断连。
- 发语音条、工具进度消息：通道侧直接不支持/静默丢弃。
- 桥本来就要能收发你的微信消息，这个能力本身就是风险，只能靠白名单 + 凭证加密 + 角色隔离缩小。
- hook 脚本更新无 hash、账本 24 小时过期、冒烟测试发真消息等，见 AUDIT.md 未修清单。
- 没有 100% 安全的保证，以上补丁只是堵住已发现的口子。
