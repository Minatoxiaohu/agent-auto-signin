# agent-auto-signin

> WorkBuddy / Trae / MiniMax Code / 百度搭子（DuMate）/ TeleAgent / Qoder 六款 AI 桌面端的每日免费积分自动领取脚本。
> 纯官方接口实现、幂等可重复执行，支持一键接入任意 Agent 自动化流程。

## 项目简介

六个 AI 桌面端产品每天都有「签到领积分」活动（WorkBuddy 每日 100 分、Trae 每日 200 分、MiniMax Code 每日 400 分、百度搭子每日 500 分、TeleAgent 每日 100 分、Qoder 每日 100 Credits），手动签到容易忘、积分会浪费。本项目读取各桌面端**本机已有的登录凭据**，直接调用官方签到接口完成领取——不开 GUI、不模拟点击、不需要客户端保持运行。

> 💡 **项目缘起**：WorkBuddy 端的积分领取方案（凭据定位 + 接口协议）来自 [88lin/workbuddy-auto-signin](https://github.com/88lin/workbuddy-auto-signin) 的启发，在此致谢；Trae、MiniMax Code、百度搭子与 TeleAgent 端为本项目独立逆向实现。

**About 建议文案（GitHub 仓库描述）：**

```
WorkBuddy / Trae / MiniMax Code / 百度搭子 / TeleAgent / Qoder 六端每日签到自动领取脚本：纯接口实现、幂等安全，支持集成到 WorkBuddy 自动化、任意 Agent Skill 或系统 crontab。
```

Topics 建议：`automation` `checkin` `signin` `agent` `workbuddy` `trae` `minimax` `dumate` `teleagent` `qoder` `python`

## 支持的平台

| 平台 | 每日奖励 | 凭据来源 | 接口 | 脚本 |
|------|---------|---------|------|------|
| WorkBuddy | 100 积分 | 桌面端写出的会话文件，token 为 `$wbEncrypted` 信封（AES-256-GCM；密钥由客户端原生存储模块保管，脚本借客户端 Electron 运行时取用） | `{endpoint}/v2/billing/meter/daily-checkin` | `workbuddy_signin.py` |
| Trae CN（原 SOLO CN） | 200 积分 | `storage.json` 加密登录态（AES-128-CBC 本地解密） | `api.trae.cn/.../checkin_credits/{status,claim}` | `trae_signin.py` |
| MiniMax Code | 400 积分（连签第 4/7 天 1000） | 新版（≥2026-10-19）：`~/.minimax/auth/<env>/<region>/mcode-public/auth.json` 的 OAuth token（`mmoat_` 前缀）；旧版回退 webview leveldb JWT | `agent.minimax.cn/.../signin/{status,claim}` | `minimax_signin.py` |
| 百度搭子 DuMate | 500 积分 | `auth.json` 加密 Cookie（AES-256-GCM 本地解密） | `console.bce.baidu.com/api/dumate/points/{loginBonusInfo,loginBonus}` | `dumate_signin.py` |
| TeleAgent（星辰超级智能体） | 100 积分 | `app-auth/token.json` 的 Electron safeStorage 密文（keychain 口令 + AES-128-CBC 本地解密）；失败时回退 `Partitions/*/Local Storage/leveldb` 提取 | `agent.teleai.com.cn/superCowork/sapi/user/portal/companyStore/{v2/checkDayTask,checkTask?type=daily_login}` | `teleagent_signin.py` |
| Qoder CN | 100 Credits（每日 10:00 UTC+8 刷新，领取后 30 天有效） | `auth.v1.dat` 的 Electron safeStorage 密文（keychain 条目 `Qoder CN App Safe Storage`：口令 + AES-128-CBC 本地解密，与 TeleAgent 同款） | `openapi.qoder.com.cn/sash/api/v1/me/campaigns`（查）+ `.../campaigns/{id}/claim`（领） | `qoder_signin.py` |

### 客户端版本相关注意事项

- **WorkBuddy 自 2026-09-20 起把 `auth.accessToken` / `refreshToken` 改为加密信封**
  （`{"$wbEncrypted":1,"envelope":"<base64>"}`，AES-256-GCM）。同目录 `*.info` 历史备份里的
  明文 token 早已过期，继续回退只会拿到误导性的 `401`。脚本现在的取法：读主凭据文件的信封 →
  向客户端原生存储模块要 `atRestSecretKey`（用客户端自带的 Electron 运行时
  `ELECTRON_RUN_AS_NODE` 调 `process._linkedBinding("electron_browser_workbuddy_storage").loggerGet()`，
  密钥由客户端钥匙串保护，脚本不落地、不打印）→ `key=sha256(atRestSecretKey)` 做 AES-256-GCM 解密。
  因此 **WorkBuddy 端现在需要 `pip install cryptography`**，且本机要装着 WorkBuddy 客户端
  （默认 `/Applications/WorkBuddy.app`，可用 `WORKBUDDY_APP_PATH` 覆盖）。
- **Trae 自 2026-12 起 status 多返回 `did_checked_in`（本设备今日已签）**：实测此时
  `checked_in` 仍是 `false`，而 `claim` 会回 HTTP 200 +「当前设备今日已经签到，请明日再来哦～」。
  脚本已把两者都按 `ALREADY` 处理——旧版会把文案误判成 `ERROR`，让每日任务天天报红。
- **Trae 已更名为 Trae CN**（2026-10-14）：App 从 `TRAE SOLO CN.app` 变为 `Trae CN.app`，数据目录同步变为
  `~/Library/Application Support/Trae CN/`，`product.json` 的 `packageType` 变为 `TRAE_CN`
  （客户端据此发 `req_source=1`，旧值 2 会被拒）。脚本自动读取 `product.json` 的 `appVersion` / `packageType`，
  客户端升级无需手改。
- **Trae 的 `x-device-id` 必须是 aha 服务端注册 ID**（纯数字，如 `3340774818975139`），
  持久化在 `~/Library/Application Support/Trae CN/ahanet/tt_net_config.config`。
  用 VS Code 的 `@vscode/deviceid`（UUID 形态）会被服务端判定为非客户端请求，
  `claim` 恒返回 `9074 当前参与用户太多`（而 `status` 不校验该头，所以看起来"状态正常"）。
- **MiniMax Code 于 2026-10-19 起切换为 Shared MCode OAuth**：凭据从 webview leveldb 明文 JWT
  改为 `auth.json` 中的不透明 `mmoat_` token，鉴权头改为 `Authorization: Bearer`，域名改为 `agent.minimax.cn`。
  脚本已适配新版，并支持 `minimax_signin.py login`（device flow + PKCE）重新授权。
  ⚠️ refresh token 是**轮换制**，服务端每次刷新都换发新 token、旧 token 立即作废，
  脚本刷新后必须原子写回 `auth.json`，切勿"只调 refresh 不写回"（会导致客户端自登出）。
- **DuMate 的领取接口按 `dumate-version` 头校验最低版本**：客户端 `buildRequestHeaders()` 会带
  `channel: dumate-client` 和 `dumate-version: <客户端版本>`。脚本早期只带 Cookie/csrftoken，
  `GET loginBonusInfo` 正常但 `POST loginBonus` 恒返回 HTTP 200 + `code 410105`
  「您当前版本无法参加此活动，请更新成最新版本」——服务端把「缺版本头」当成旧版本拒绝，
  和客户端是否真过期无关（手动领正常、Cookie 有效即可复现）。脚本现在从
  `/Applications/DuMate.app/Contents/Info.plist` 动态读 `CFBundleShortVersionString` 带上该头，
  客户端升级自动跟随，可用 `DUMATE_VERSION` 覆盖；不要硬编码版本号。
- **TeleAgent 的凭据目录是 `~/.local/share/TeleAgent`**（不是 `Application Support`，后者是空壳）。
  主路读 `users/<userHash>/app-auth/token.json`，用 Electron safeStorage 的方式解密
  （macOS：keychain 条目 `TeleAgent Safe Storage` → PBKDF2-HMAC-SHA1(pw, "saltysalt", 1003, 16B)
  → AES-128-CBC，IV 为 16 个空格；Windows 走 DPAPI；Linux v11 用固定口令 `peanuts`）。
  主路失败（例如凌晨定时任务时屏幕锁定、keychain 不可访问）会自动回退到 leveldb 目录用 `strings`
  提取候选 token 并逐个试探——leveldb 里会残留**已过期**的历史 token，所以必须试探而非直接使用。
- **TeleAgent 的领取接口是「静默幂等」的**：今日已领时 `checkTask` 仍返回
  `{"code":200,"msg":"success","data":[]}`，**没有任何错误码**。因此脚本以「领取后重查
  `v2/checkDayTask` 的 `claimed_today` 是否翻转」为唯一成功判据，无证据不报 CLAIMED。
- **Qoder 走 campaign 活动体系，鉴权头 `Cosy-ClientType` 必须是数字字符串 `"10"`**：
  逆向客户端 `xL()`（`Qc.clientType=10`）得到。曾按社区线索用 `"qoderapp"`（那是 QCS 配置
  命名空间的 clientType，非网关鉴权用），导致 `/sash/api/v1/me/campaigns` 恒返回空列表
  （`claimable:false`），把「有可领活动」误读成「无活动」；改回 `"10"` 立即返回当天的
  `CLAIM_BENEFIT` 活动。脚本在 `campaigns` 里找 `actionType=CLAIM_BENEFIT & benefit.kind=CREDITS`
  的项，对 `claimStatus=CLAIMABLE` 的 `POST .../campaigns/{id}/claim`；回执 `replayed=true`
  或状态已 `CLAIMED` 按幂等处理。凭据 `auth.v1.dat` 的解密与 TeleAgent 同款（safeStorage）。


## 快速开始

```bash
# 六端全部执行（推荐，幂等可重复跑）
python3 scripts/run_all.py

# 只跑某一端
python3 scripts/workbuddy_signin.py auto
python3 scripts/trae_signin.py auto
python3 scripts/minimax_signin.py auto
python3 scripts/dumate_signin.py auto
python3 scripts/teleagent_signin.py auto
python3 scripts/qoder_signin.py auto

# 调试子命令
python3 scripts/workbuddy_signin.py status   # 只查状态
python3 scripts/trae_signin.py status
python3 scripts/minimax_signin.py status
python3 scripts/dumate_signin.py status
python3 scripts/teleagent_signin.py status
python3 scripts/qoder_signin.py status
```

环境要求：Python 3.8+；Trae、TeleAgent 与 Qoder 解密用到 `openssl` 命令行（macOS/Linux 自带）；TeleAgent 的 leveldb 回退路径用到 `strings`（同样自带）；百度搭子与 WorkBuddy（2026-09 起为加密凭据）解密需要 `pip install cryptography`，其余脚本零依赖。

## 输出契约（供 Agent / 程序解析）

每个脚本输出**一行 JSON**，人话结果在 `report` 字段：

```json
{"result": "CLAIMED", "report": "成功领取 100 积分（连续 3 天，累计 300 积分）", ...}
```

| result | 含义 | 是否失败 |
|--------|------|---------|
| `CLAIMED` | 本次领取成功 | 否 |
| `ALREADY` | 今天已领过（接口幂等） | 否 |
| `INACTIVE` | 签到活动未开启 / 今日不可领 | 否 |
| `PENDING` | 今日可领但未领取（status 模式） | 否 |
| `GROWTH` | WorkBuddy 成长中心执行完毕 | 视情况 |
| `NO_SESSION` | 登录态过期，需重新登录桌面端 | 是 |
| `NO_AUTH` | 本机未找到凭据，需先登录客户端 | 是 |
| `NETWORK` / `TIMEOUT` | 网络不可达 / 时间预算耗尽 | 是 |
| `ERROR` / `UNKNOWN` | 接口或脚本异常 | 是 |

退出码：`0` 正常（含 ALREADY）、`1` 硬失败、`2` 用法/凭据错误。**任何情况下脚本都不会打印 token。**

## 常见问题：WorkBuddy 报 `NO_AUTH` / `401`

2026-09-20 起 WorkBuddy 桌面端把会话 token 加密成 `$wbEncrypted` 信封，明文只存在于
升级前的历史备份里（早已过期）。脚本不再回退到备份，而是按下面的链路解密：

```
~/Library/Application Support/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info
  └─ auth.accessToken = {$wbEncrypted:1, envelope:"<base64(JSON)>"}
       suite/keyId/nonce/authTag/ciphertext（AES-256-GCM）
密钥：客户端原生存储模块的 atRestSecretKey（受客户端钥匙串保护）
      → 用 WorkBuddy.app 自带的 Electron 运行时（ELECTRON_RUN_AS_NODE）调
        process._linkedBinding("electron_browser_workbuddy_storage").loggerGet() 取得
      → key = sha256(atRestSecretKey字符串)，AAD 按客户端 buildAuthenticatedContextAad 复刻
```

| 现象 | 原因与处理 |
|------|-----------|
| `NO_AUTH ... 解密需要 cryptography` | `pip install cryptography` |
| `NO_AUTH ... 取不到客户端 at-rest 密钥` | 本机没装 WorkBuddy（默认 `/Applications/WorkBuddy.app`），可设 `WORKBUDDY_APP_PATH`；或手工给 `WORKBUDDY_AT_REST_SECRET` |
| `401` | token 本身已过期/被风控：打开 WorkBuddy 桌面端刷新一次登录态 |
| `NO_AUTH ... asym-v1 信封` | 客户端又升级了加密方案，需按新协议适配 |

> 探测密钥只是只读调用客户端自己的运行时，不会启动 GUI、不会修改客户端任何文件，也不会打印密钥。

## 常见问题：TeleAgent 报 `NO_SESSION` / `NO_AUTH`

TeleAgent 的登录态由主进程用 Electron safeStorage 加密存两份（互为补充）：

```
~/.local/share/TeleAgent/users/<userHash>/app-auth/token.json   # 主路：权威密文
~/.local/share/TeleAgent/Partitions/*/Local Storage/leveldb     # 备路：渲染进程历史残留
```

脚本先解 `token.json`（keychain/DPAPI + AES），解不出来才回退用 `strings` 从 leveldb 抓候选 token
并逐个试探。鉴权只需要一个 `X-Token` 头（逆向自客户端 request 层 `e1()`）；其余 `X-Timestamp` /
`X-Nonce` / `X-Device-Id` / `X-App-Version` 服务端实测均为可选，无签名、无 CSRF。
因此**不依赖客户端运行、不依赖设备号**。

| 现象 | 原因与处理 |
|------|-----------|
| `NO_AUTH` 且提示 keychain/openssl | 屏幕锁定或钥匙串未解锁，`security` 取不到口令；解锁后重跑，或依赖 leveldb 回退 |
| `NO_SESSION` | 本地 token 已失效：重新登录一次 TeleAgent 桌面端即可 |
| `ERROR ... 复核未看到 claimed_today 变化` | 领取请求已受理但状态未翻转（服务端延迟/被拦截），稍后跑 `status` 确认 |

> 社区常见的 TeleAgent 方案是 Windows 上的 uiautomation 模拟点击（账户菜单 → 积分福利社 → 立即领取），
> 踩坑极多（Electron 拦截 `mouse_event`、模糊匹配误点侧边栏同名任务、点完菜单关闭需重开验证、
> PowerShell GBK 乱码、多进程取错窗口）。本项目改为接口直调，上述问题全部不存在。

## 常见问题：MiniMax Code 报 `NO_SESSION` / `NO_AUTH`

MiniMax 桌面端自 2026-10-19 起改为 **Shared MCode OAuth** 架构，凭据不再存放在 webview
localStorage 里，而是由主进程写入：

```
~/.minimax/auth/<buildEnv>/<region>/mcode-public/auth.json
```

里面是**不透明 token**（`mmoat_` 前缀，非 JWT），访问签到接口需要
`Authorization: Bearer <token>`，接口域名也从 `agent.minimaxi.com` 迁到了 `agent.minimax.cn`。
本项目的脚本已适配新架构（同时保留旧版 leveldb JWT 作为回退路径）。

如果你的客户端升级较新、脚本仍读不到凭据，可以走 **device flow 重新授权**：

```bash
python3 scripts/minimax_signin.py login
# 打印形如 https://account.minimax.cn/oauth-authorize?user_code=XXXX-XXXX 的链接
# 浏览器打开确认后，凭据自动写入 auth.json，之后 auto 即可正常领取
```

accessToken 有效期仅 1 小时，脚本会用 `refresh_token` 自动续期（**续期时会带跨进程锁并把新
token 写回文件**，与服务端的 refresh token 轮换机制兼容，因此客户端不在线也能长期运行）。

## 如何集成到你的 Agent 产品

详见 **[docs/INTEGRATION.md](docs/INTEGRATION.md)**，三种方式：

1. **WorkBuddy 自动化任务**——配置每日定时 prompt，让 Agent 读脚本输出逐端汇报（开箱即用示例）；
2. **通用 Agent Skill**——把本项目包装成 Claude Code / CodeBuddy / 自研 Agent 的技能，`examples/agent-skill-SKILL.md` 是可直接套用的模板（含调度建议、汇报格式约束、异常处理约定）；
3. **系统级定时任务**——crontab / launchd / Windows Task Scheduler，配合 `run_all.py` 的汇总行做日志或通知。

关键集成约定：各端脚本相互独立、一端失败不影响其余；所有 result 均幂等，重复执行无害；`NO_SESSION`/`NO_AUTH` 时提示用户重新登录对应客户端即可恢复。

## 设计要点

- **只走接口，不模拟 GUI**：GUI 自动化在 macOS 上会触发权限问题和窗口状态异常（踩过的坑已记录在脚本注释里）。
- **凭据零拷贝**：直接读本机桌面端已写出的凭据文件，不要求用户手工导出任何 secret。
- **借用客户端运行时解密钥**（WorkBuddy 端）：at-rest 密钥被客户端钥匙串锁住、也不落明文文件，
  脚本改用客户端自带的 Electron 运行时只读地问一句 `loggerGet()`，既不需要 GUI、也不复制密钥到磁盘。
- **时间预算机制**（WorkBuddy 端）：受计划任务 ExecutionTimeLimit 启发，自设运行预算确保总能写出结果，不会无声死掉。
- **沙箱友好**：用「试读 1 字节」代替 `os.path.exists()`，绕开部分 Agent 执行沙箱对受保护路径的假阴性。

## 免责声明

本项目仅供学习交流与个人效率自动化使用，请遵守各产品服务条款；接口协议可能随客户端版本变化，失效请提 issue。凭据仅在本地读取，任何情况下不会上传或打印。

## 致谢

- **[88lin/workbuddy-auto-signin](https://github.com/88lin/workbuddy-auto-signin)**：本项目灵感与 WorkBuddy 端方案的直接来源（凭据文件定位、签到/成长中心接口协议均参考该实现，并在此基础上做了沙箱兼容、时间预算、退出码分级等加固）。
- Trae 登录态解密方案与 Trae 论坛社区公开实现交叉验证。
- 百度搭子端协议（Cookie 加密布局、csrftoken 鉴权）为本项目独立逆向自 DuMate 客户端。
- TeleAgent 端协议（积分福利社签到/领取接口、`X-Token` 鉴权、safeStorage 凭据布局）为独立逆向自 TeleAgent 客户端。

## License

[MIT](LICENSE)
