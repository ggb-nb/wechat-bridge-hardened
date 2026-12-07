# 升级移植清单（F5-01）— 上游出了新版 ilink.py 时怎么把加固带过去

## 为什么不能直接重打补丁

`apply_hardening.py` 只接受 v1.3.2（VERSION 门控）。上游新版
（比如 1.3.3、1.3.4）的代码变了：锚点可能挪位、改写、消失。
把旧补丁强行打到新代码上，要么漏打（留洞），要么打错位置
（把桥打坏）。所以升级是**人工移植**，不是自动重跑。

## 步骤（按顺序，一步都不能跳）

1. **拿新版代码（只读）**：从 GitHub 下载新版 ilink.py 到临时目录，
   不要覆盖桥里的旧文件，不要运行它。
2. **跑移植检查**：
   ```
   python3 upgrade_porting.py /tmp/new-ilink.py
   ```
   它对 P1–P22 逐条报告 APPLIES / MISSING / AMBIGUOUS，并给出
   每条在新版上要核对什么。退出码 0 才表示全部 APPLIES。
3. **逐条人工核对**（见下表）。MISSING 或 AMBIGUOUS 的条目：
   打开新版代码，找到对应的功能点，按“新版等价写法”重写补丁，
   更新 `apply_hardening.py` 里那条的锚点（锚点必须在新版上
   恰好出现一次），并在 CHANGELOG.md 里记下“Pxx 在新版上改为
   ……”。**上游已经自己修掉的漏洞**（比如新版自带 hash 校验）：
   该条标记为“已过时（上游已修）”，不要再打，但要在 CHANGELOG
   里写清依据（新版哪行代码证明已修）。
4. **在副本上打补丁**：把新版文件复制一份，在副本上跑
   `apply_hardening.py`，要求全部 PATCHED、零 SKIPPED。
   任何 SKIPPED 都停下，回到步骤 3。
5. **跑自检**：`python3 verify_hardening.py /tmp/patched-bridge`，
   要求 VERIFY_OK。注意：新版的 VERSION 标记要改成下一个加固
   版本号（规则见下），verify_hardening.py 的 EXPECTED_VERSION
   与 CRITICAL_MARKERS 也要同步改，否则自检永远报“版本不对”。
6. **跑测试**：`python3 -m unittest discover -s tests`，全部通过
   才能上线；新增的补丁写法要补测试。
7. **对照契约**：上游新版 AGENTS.md 会被下载成 `AGENTS.md.new`，
   把 AGENTS-hardened.md 的改动重新对照上去再替换（见 WIRING.md §6）。
8. **备份**：上线前把旧的加固版 ilink.py 备份到桥目录之外，
   再替换桥里的文件。替换后立刻再跑一次 verify_hardening.py，
   确认桥里跑的就是刚验过的那份。

## 版本号规则

加固版 VERSION 永远是“上游版本 + .1”：1.3.2 上游 → 1.3.2.1；
1.3.3 上游 → 1.3.3.1。解析为元组时 (1,3,2,1) > (1,3,2) 但
< (1,3,3)，所以上游的更新检查仍能看到更新；不要把加固版写成
下一个上游版本号（比如在 1.3.2 上写 1.3.3），那会让更新检查
以为已经是最新版。

## 逐条核对表（P1–P22）

| 补丁 | 新版上核对什么 | 若上游改了怎么办 |
|---|---|---|
| P1 hash 强制 | `cmd_update_to` 是否仍无 hash 就警告安装 | 锚点改写；若上游已强制 hash，标记过时 |
| P2 登录跳转白名单 | `_follow_login_redirect` 是否仍跟绝对 URL | 锚点改写；若上游自带白名单，对比域名清单 |
| P3b 数据目录权限 | BRIDGE makedirs 与二维码写盘是否仍默认权限 | 锚点改写 |
| P4 绑定 300 秒 | `BIND_DEFAULT_SECONDS` 是否仍是 600 | 数值改写 |
| P5 媒体后缀白名单 | `download_media_item` 是否仍用发送方文件名取后缀 | 锚点改写 |
| P6 媒体 URL 白名单 | `download_media_item` 是否仍不校验 full_url | 锚点改写 |
| P7 验证码编码 | `cmd_login` 是否仍把 verify_code 拼进 URL | 锚点改写 |
| P8 api() 10MB 上限 | `api()` 是否仍无界 `r.read()` | 锚点改写 |
| P10 引用缓存 7 天 | `QUOTE_CACHE_TTL` / `QUOTE_CACHE_CAP` 的值 | 数值改写 |
| P11 去重 5000 | `SEEN_CAP` 的值 | 数值改写 |
| P12 health 脱敏 | `cmd_health` 是否仍打印 poll.log 尾部 | 锚点改写 |
| P13 媒体状态码 | `_http_get_range` 是否仍忽略 HTTP 状态 | 锚点改写 |
| P14 filekey secrets | filekey 是否仍用 `random.getrandbits` | 锚点改写 |
| P15 二维码编码 | `get_qrcode_status` URL 是否仍拼 qrcode | 锚点改写 |
| P16 媒体保留 7 天 | `MEDIA_PRUNE_MAX_AGE_DAYS` 的值 | 数值改写 |
| P17 bind 300 秒上限 | `wait_secs` 是否仍只在 `cmd_bind`（F5-03：login 不限） | 锚点改写；若上游把 login 也限了，重新评估 |
| P18 tag 白名单 | `cmd_update_to` 的 tag 校验是否仍只有 `/` 与 `..` | 锚点改写 |
| P20 跨域跳转 | `BASE_URL` 锚点是否仍在、`api()` 是否仍用 `urllib.request.urlopen`（自动跟跨域跳转） | 锚点改写；若上游换了 http 库，重写 P20（守卫装在 import 时的 opener 上，覆盖全部 urlopen 调用） |
| P21 账本 7 天 | `SEND_LEDGER_TTL` 的值 | 数值改写 |
| P22 摘要不推 release notes | `_update_notify_text` 是否仍把摘要推给微信 | 锚点改写 |

（PATCHES_ALL 的全局替换：P3a 数据目录 0700、P9 `random` →
`secrets`、P13b 等——核对时用 upgrade_porting.py 的计数提示，
与 apply_hardening.EXPECTED_PATCH_COUNTS 对照。）

## 不能移植的情况

- 新版重写了整个更新/登录/媒体模块，锚点全灭：不要硬移植，
  按新版代码重写对应补丁，视同一次新的审计（AUDIT.md 记一节）。
- 新版改了数据文件格式（比如 session.json 结构变了）：先核对
  session_crypto / access_control 的读写假设，再移植。
- 时间不够：**宁可不上新版，也不要上线一个没打完补丁的版本**。
  旧加固版能跑就继续跑，等移植完成再升。
