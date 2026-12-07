# 测试报告 — 补漏洞专项（2026-12-07）

只运行我方新文件的测试。未运行原项目代码，未安装、登录、扫码。
加固版仍未安装、未运行。没有 100% 安全。

## 本轮：编译与单元测试

- 命令：`python3 -m py_compile access_control.py features.py session_crypto.py hook_hardening.py apply_hardening.py verify_hardening.py patch_session_wiring.py upgrade_porting.py tests/test_hardened.py`
- 结果：**通过**，全部我方文件可编译（含新增的 3 个模块）。
- 命令（带 cryptography 的 venv）：`/tmp/venv-crypto/bin/python -m unittest discover -s tests`
- 结果：**104 个测试，104 通过，0 跳过**（80 旧 + 24 新：TestRound9PriorityFixes）。
- 命令（系统 Python，无 cryptography）：`python3 -m unittest discover -s tests`
- 结果：**104 个测试，101 通过，3 跳过**（3 个加密测试跳过，与改动前一致）。
- 新增测试覆盖：verify_hardening 通过/抹掉检出/版本错误/上游 AGENTS 检出/备份清理与拒绝；is_window_decision 主人限定与裸肯定词；绑定单文件原子确认与旧确认文件只读；格式版本号标记与未来版本拒绝；validate_send_path；滑动窗口限流（无分钟边界翻倍）；锁文件清理；代码块分段；语音关卡；租约 touch；损坏摘要队列移旁备查；EncryptedSessionStore 接线与迁移；upgrade_porting 全适用/全缺失；P19 接线补丁成功/拒绝/重复运行拒绝。

### 本轮测试发现的回归与真 bug（已修）

1. **裸肯定词“好”从不是决定**：文档一直说主人窗口内的“好”是决定，
   但 CONFIRM_WORDS 里根本没有“好”，`is_window_decision("好", owner, ...)`
   返回 False。新增 `BARE_AFFIRMATIVE_WORDS` 修掉，测试覆盖。
2. **旧加密测试用 `{"token": ...}`**：U4-06 后 `save_session_encrypted`
   拒绝无 bot_token 的会话；该测试之前因无 cryptography 一直被跳过，
   从未跑过。已改为 `{"bot_token": ...}`。
3. **两个新加密测试在系统 Python 上报错而非跳过**：`session_crypto`
   在模块层 import cryptography，测试先 import 模块再判断可用性。
   已改为先 `importlib.util.find_spec` 判断再 import。
4. **测试断言写错**：`non_owner_affirmative_in_owner_window("订阅", ...)`
   应为 True（非主人说“订阅”同样是危险情形），已修正断言。
5. **旧测试按旧行为断言**：`test_confirm_binding_dedup_and_empty` 与
   `test_confirm_binding_corrupt_raises` 按两文件确认写成，已按 X-04
   单文件原子写更新（确认只写 pending_bindings.json；损坏 pending
   文件时返回 False，不抛错；损坏旧确认文件不再阻塞确认）。

## 终极复查（2026-12-07，早于本轮）

## 第 1 轮：编译与静态检查

- 命令：`python3 -m py_compile *.py tests/*.py`
- 结果：**通过**，全部我方文件可编译。

## 第 2 轮：单元测试全跑

- 命令：`python3 -m unittest discover -s tests`
- 基线（复查前）：70 个测试，69 通过，1 跳过（本机无 cryptography）。
- 本轮新增 TestRound8Fixes：8 个测试（版本 1.3.2.1、规范化命令、审批 id 随机、
  批准一次性、身份问句长度门、今日待办标记、摘要 36h 新鲜度、空会话拒绝保存）。
- 本轮修复回归时新增：`test_build_digest_utc_now_converted_to_shanghai`、
  `test_rate_limiter_creates_missing_data_dir`。
- **最终：80 个测试，79 通过，1 跳过（无 cryptography，与改动前一致）。**

### 本轮测试发现的回归（已修）

1. **审批 id 改随机后，旧测试 `test_approval_id_deterministic` 失败**——是预期
   变更（X-02 取代 B7-09），测试已更新为断言 id 随机、不可预测。
2. **VERSION 1.3.3 改为 1.3.2.1 后，旧测试断言 1.3.3 失败**——是预期变更
   （F1-01），测试已更新。
3. **P18 的 X-23 修复一度改错了锚点**：把 `re.search` 加进了旧锚点，导致在
   真实 v1.3.2 上 P18 永远 SKIPPED。测试发现后已纠正：旧锚点保持原样，
   新条件同时含 fullmatch 与 alnum 检查，"." 现被拒绝。
4. **`consume_approval` 曾用错签名**（`_load_approvals(data_dir)` 应为 Path、
   `_save_approvals` 不存在），测试发现后已按 `_approval_path` +
   `_atomic_write_json` 重写。
5. **`RateLimiter` 在全新数据目录不存在时崩溃**（FileNotFoundError）——
   测试发现的新 bug（R4h），已在 `__post_init__` 里 `makedirs`。
6. **`build_digest` 的 UTC 时间未转上海时区**（15:00 UTC 应为晚上好，
   却报下午好）——测试发现，F1-13 修复曾误落到 `is_dnd_now` 而非
   `build_digest`，已补正并加回归测试。

## 第 3 轮：补丁脚本 fail-closed 测试（假文件）

- 缺失锚点的 v1.3.2 文件：退出码 1，报 SKIPPED，**原文件未改动、无备份**。通过。
- 非 1.3.2 输入：退出码 1，拒绝。通过。
- 由 PATCHES 锚点拼成的合成文件：19/21 条 PATCHED，P9 两条 SKIPPED
  （合成夹具缺少 P9 的上下文），退出码 1，**未写盘、无备份**——fail-closed
  行为正确。成功路径以单元测试的 `_fake_ilink` 夹具为准（通过）。

## 第 4 轮：权限隔离场景测试

- 主人分类 owner / 非主人 other：通过。
- 非主人发“学习通进度”：固定拒绝 `(这个我不能说，你直接问他本人。, True)`。通过。
- 审批：记录 → 主聊天批复 → `is_approved` 为真 → `consume_approval`
  一次后 `is_approved` 为假。**通过**（一次性批准）。
- 隐私遮蔽：电话/邮箱/学号均被隐藏。通过。
- 限流：非主人 12 次调用只放行 10 次，主人 35 次只放行 30 次。通过。

## 第 5 轮：边界与失败场景测试

- 空回复 `humanize_reply("")` 返回 `[]`（什么都不发）。通过。
- 200 句长回复拆成 11 条气泡（每条 ≤300 字）。通过。
- 长身份问句不吞掉真实请求。**通过**（U4-04）。
- 摘要 sections 文件超过 36 小时：抛 RuntimeError，拒绝发送。通过。
- 审批文件损坏：`decide_approval` 返回 False，不崩整批。通过。
- DND 23:30 为真；UTC 时间摘要问候语已修正为上海时间。通过。
- 待办文件目录不存在：回“今天的待办还没写”，不崩。通过。

## 回归结论

- 无未修复的测试失败。80 测试中 79 通过、1 跳过。
- 本轮测试共发现 6 个回归/新 bug，全部已修复并加回归测试。
- 仍未修的问题见 AUDIT.md 第八节（含 U4-01、X-01、X-04、D2-01、F5-01 等）。

## 表情包功能（2026-12-07，用户要求暂停安装后新增）

- 命令：`python3 -m py_compile features.py tests/test_hardened.py` 通过；
  `python3 -m unittest discover -s tests` 结果：**109 个测试，109 通过，3 跳过**
  （104 旧 + 5 新 TestStickers；3 跳过是无 cryptography 的加密测试，和改动前一致）。
- 新增测试覆盖：列表/查找（精确、子串、stickers.json 标签）、路径穿越与坏后缀拒绝、
  回复流程（help/list/send_image/not_found、非主人也可收表情回复）、
  ilink 参数拼接与未校验路径抛错。
- 未运行原项目代码，未安装、登录、扫码。加固版仍未安装、未运行。

## 补齐 P20–P22，自检 VERIFY_OK（2026-12-07）

- /tmp 原版 v1.3.2 副本实测：`apply_hardening.py` 22 条命名补丁 +
  P9 两条全局替换全部 PATCHED，0 条 SKIPPED，备份已生成。
- `python3 -m py_compile` 打好补丁的文件：通过。
- `verify_hardening.py /tmp/verify-bridge`：**VERIFY_OK，退出 0**。
  3 条警告均为 /tmp 测试副本缺 AGENTS.md / hook 脚本 / data 目录，
  不是失败。
- 全量测试：`python3 -m unittest discover -s tests`，
  **112 个测试，112 通过，3 跳过**（109 旧 + 3 新 TestP20P21P22：
  补丁标记存在、P20 跨域守卫本地服务器实测挡跨域放同域、
  打补丁后自检通过；3 跳过是无 cryptography 的加密测试）。
- 测试中发现 1 个新测试本身的命名空间 bug（把 urllib.request
  当顶层 urllib 传），已修测试，补丁未动。
- 未运行原项目桥，未安装、登录、扫码。
