# 更新日志

本项目各端协议随客户端版本变化，本日志按时间倒序记录功能与协议适配变更。

## [2026-12-15] 新增 Qoder CN 端（第六端）

### 新增
- **Qoder CN 每日签到自动领取**（`scripts/qoder_signin.py`）：每天 100 Credits（每日 10:00 UTC+8 刷新，领取后 30 天有效）。纯接口实现、幂等、不模拟 GUI，客户端无需保持运行。
  - 凭据：读 `~/Library/Application Support/com.qodercn.app.stable/auth.v1.dat`（Electron safeStorage，keychain 条目 `Qoder CN App Safe Storage` → AES-128-CBC 本地解密，与 TeleAgent 同款方案）。
  - 接口：`GET /sash/api/v1/me/campaigns` 查活动、`POST /sash/api/v1/me/campaigns/{id}/claim` 领取（`openapi.qoder.com.cn`）。
  - 子命令 `auto` / `status` / `claim`，输出契约与其余各端一致。
- 新增环境变量 `QODER_DATA_DIR` / `QODER_TOKEN` / `QODER_SAFE_STORAGE_PASSWORD`。

### 变更
- `scripts/run_all.py` 纳入 `qoder`，`run_all.py qoder` 可单跑；全量执行由五端变为六端。
- README、`docs/INTEGRATION.md`、`examples/agent-skill-SKILL.md` 同步补充 Qoder 的平台矩阵、环境变量、调用命令与注意事项。

### 关键坑（协议要点）
- Qoder 的鉴权头 **`Cosy-ClientType` 必须是数字字符串 `"10"`**（逆向客户端 `xL()`，`Qc.clientType=10`）。用 `"qoderapp"`（QCS 配置命名空间的 clientType）会让 `campaigns` 恒返回空列表，把「有可领活动」误读成「无活动」。
- macOS `security` 读 keychain 口令偶发 item-not-found，已加 3 次重试消化瞬时抖动。

## 往期里程碑

- **2026-12-01** 适配 WorkBuddy 加密凭据（`$wbEncrypted` 信封）与 Trae `did_checked_in` 已签幂等语义。
- **2026-11-04** 新增 TeleAgent（星辰超级智能体）端，凭据改为 safeStorage 主路 + leveldb 回退。
- **2026-10-31** 修复 Trae claim 长期 9074：`x-device-id` 应为 aha 服务端注册 ID。
- **2026-10-25** 适配 MiniMax Shared MCode OAuth 架构（device flow + refresh token 轮换写回）；Trae 客户端更名 Trae CN。
- **2026-09-09** 新增百度搭子（DuMate）端；初始发布 WorkBuddy / Trae / MiniMax Code 三端。
