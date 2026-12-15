"""Qoder CN（阿里 Cosy 平台 AI IDE）每日签到自动领取脚本（每天 100 Credits）。

原理：与其它端一致——读本机客户端已写出的登录凭据，直调官方接口，不开 GUI、不模拟点击，
**客户端不需要保持运行**。

Qoder 的「每日领 100 Credits」不是独立 signin 接口，而是走 campaign 活动体系：
  GET  https://openapi.qoder.com.cn/sash/api/v1/me/campaigns
        返回活动列表；每日签到项 actionType=CLAIM_BENEFIT、benefit.kind=CREDITS、
        claimStatus ∈ {CLAIMABLE, CLAIMED}
  POST https://openapi.qoder.com.cn/sash/api/v1/me/campaigns/{campaignId}/claim
        领取；成功回 {"status":"CLAIMED","replayed":false,"benefit":{...}}，
        重复领回 replayed=true（幂等）

⚠️ 鉴权头关键点（逆向自客户端 app.asar 的 xL()=Lqt()）：
  Authorization: Bearer <accessToken>
  Cosy-ClientType: 10         ← 必须是数字字符串 "10"（Qc.clientType=10）；
                                用 "qoderapp"（QCS 配置命名空间的值）会让 campaigns 恒返回空列表
  User-Agent: Qoder
  无 Cosy-Key / Cosy-Encrypt 签名要求（/sash 读写实测 Bearer 即可）

凭据来源：Electron safeStorage，与 TeleAgent 同款加密方案
  <data>/auth.v1.dat   内容 = "v10" + AES-128-CBC 密文（整体是加密的登录态 JSON）
  解密：macOS 从 keychain 条目 "Qoder CN App Safe Storage" 取口令
        → PBKDF2-HMAC-SHA1(pw,"saltysalt",1003,16B) → AES-128-CBC（IV=16 个空格）；
        Windows 走 DPAPI；Linux v11 固定口令 "peanuts"。AES 由系统 openssl 完成。
  解出明文为 JSON：{token, tokenType:"accessToken", refreshToken, expiresAt, user:{...}}

accessToken 有效期约 30 天；过期时打开 Qoder 客户端会自动刷新 auth.v1.dat，
脚本每次读最新文件即可，无需自行实现 OAuth 刷新。

依赖：零第三方依赖（标准库 + 系统自带 openssl；Windows 走 ctypes 调 DPAPI）。

用法：
  python qoder_signin.py auto    # 查活动→未领才领→回报（幂等，日常用这个）
  python qoder_signin.py status  # 仅查状态（调试）
  python qoder_signin.py claim   # 仅领取（调试，幂等）

环境变量：
  QODER_DATA_DIR    Qoder userData 目录（默认 ~/Library/Application Support/com.qodercn.app.stable）
  QODER_TOKEN       直接指定 accessToken（跳过凭据读取，仅调试）
  QODER_SAFE_STORAGE_PASSWORD   Linux 下 safeStorage 口令（默认 peanuts）

输出一行 JSON，人话在 report 字段。任何情况下不打印 token。
"""

import base64
import hashlib
import json
import os
import platform
import subprocess
import sys
import urllib.error
import urllib.request

API_BASE = "https://openapi.qoder.com.cn"
PATH_CAMPAIGNS = "/sash/api/v1/me/campaigns"
REQUEST_TIMEOUT = 20
COSY_CLIENT_TYPE = "10"   # 必须为数字字符串，见模块 docstring

# macOS keychain 的 safeStorage 服务名候选（客户端用 app.getName()，改版/国际版会不同）
KEYCHAIN_SERVICES = [
    "Qoder CN App Safe Storage",
    "Qoder Safe Storage",
    "Qoder CN Safe Storage",
]


def emit(out):
    print(json.dumps(out, ensure_ascii=False, default=str))


def _readable(path):
    """沙箱环境下 os.path.exists 会误报 False，用实际试读 1 字节代替。"""
    try:
        with open(path, "rb") as f:
            f.read(1)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- 凭据定位

def user_data_dir():
    override = os.environ.get("QODER_DATA_DIR")
    if override:
        return os.path.expanduser(override)
    home = os.path.expanduser("~")
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
        return os.path.join(base, "com.qodercn.app.stable")
    if platform.system() == "Linux":
        return os.path.join(home, ".config", "com.qodercn.app.stable")
    return os.path.join(home, "Library", "Application Support", "com.qodercn.app.stable")


def auth_file():
    return os.path.join(user_data_dir(), "auth.v1.dat")


# ---------------------------------------------------------------- safeStorage 解密

def _keychain_password():
    """取 safeStorage 口令。macOS 的 security 偶发返回 item-not-found（瞬时抖动），
    对整组服务名重试几次消化偶发失败，避免每日任务因一次性读取失败误报 NO_AUTH。"""
    import time
    last = ""
    for attempt in range(3):
        for svc in KEYCHAIN_SERVICES:
            try:
                proc = subprocess.run(["security", "find-generic-password", "-s", svc, "-w"],
                                      capture_output=True, timeout=10)
            except Exception as e:
                last = "%s: %s" % (type(e).__name__, e)
                continue
            if proc.returncode == 0:
                pw = proc.stdout.decode("utf-8", "replace").strip()
                if pw:
                    return pw, None
            last = proc.stderr.decode("utf-8", "replace").strip()[:120]
        if attempt < 2:
            time.sleep(0.5)
    return None, last or "keychain 中未找到 Qoder safeStorage 条目"


def _aes_cbc_decrypt(key, iv, data):
    proc = subprocess.run(
        ["openssl", "enc", "-d", "-aes-128-cbc", "-nopad", "-K", key.hex(), "-iv", iv.hex()],
        input=data, capture_output=True, timeout=10)
    if proc.returncode != 0:
        raise RuntimeError("openssl 解密失败: %s" % proc.stderr.decode(errors="replace")[:120])
    pt = proc.stdout
    if pt and 0 < pt[-1] <= 16:
        pt = pt[:-pt[-1]]   # 去 PKCS7 padding
    return pt


def _dpapi_unprotect(blob):
    """Windows DPAPI 解密（纯 ctypes，不依赖 pywin32）。"""
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(blob, len(blob))
    in_blob = DATA_BLOB(len(blob), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
        raise RuntimeError("DPAPI 解密失败（CryptUnprotectData 返回 0）")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def decrypt_auth(blob):
    """解密 auth.v1.dat，返回登录态 JSON dict；失败抛异常。"""
    if blob[:3] not in (b"v10", b"v11"):
        raise RuntimeError("未知的 safeStorage 前缀 %r（期望 v10/v11）" % blob[:3])
    system = platform.system()
    if system == "Darwin":
        pw, kerr = _keychain_password()
        if not pw:
            raise RuntimeError("无法读取 keychain 口令（%s）" % kerr)
        key = hashlib.pbkdf2_hmac("sha1", pw.encode(), b"saltysalt", 1003, 16)
        pt = _aes_cbc_decrypt(key, b" " * 16, blob[3:])
    elif system == "Linux":
        pw = os.environ.get("QODER_SAFE_STORAGE_PASSWORD", "peanuts")
        iters = 1 if blob[:3] == b"v11" else 1003
        key = hashlib.pbkdf2_hmac("sha1", pw.encode(), b"saltysalt", iters, 16)
        pt = _aes_cbc_decrypt(key, b" " * 16, blob[3:])
    elif system == "Windows":
        pt = _dpapi_unprotect(blob[3:])
    else:
        raise RuntimeError("不支持的平台：%s" % system)
    text = pt.decode("utf-8", "replace").strip().strip("\x00")
    return json.loads(text)


def load_token():
    """返回 (token, None, None) 或 (None, result_code, report)。"""
    env_tok = os.environ.get("QODER_TOKEN")
    if env_tok:
        return env_tok.strip(), None, None
    path = auth_file()
    if not _readable(path):
        return None, "NO_AUTH", ("未找到 Qoder 登录凭据（%s）。请先登录 Qoder 桌面端，"
                                 "或用环境变量 QODER_DATA_DIR 指定数据目录。" % path)
    try:
        blob = open(path, "rb").read()
        auth = decrypt_auth(blob)
    except Exception as e:
        return None, "NO_AUTH", "解密登录凭据失败（%s: %s），请重新登录 Qoder 桌面端" % (
            type(e).__name__, e)
    token = auth.get("token")
    if not token:
        return None, "NO_SESSION", "登录态中无 accessToken，请重新登录 Qoder 桌面端"
    exp = auth.get("expiresAt")
    if exp:
        try:
            from datetime import datetime, timezone
            exp_dt = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
            if exp_dt < datetime.now(timezone.utc):
                return None, "NO_SESSION", ("accessToken 已过期（%s），请打开 Qoder 客户端"
                                            "刷新登录态" % str(exp)[:10])
        except Exception:
            pass
    return token, None, None


# ---------------------------------------------------------------- HTTP

def request(path, token, method="GET", body=None):
    headers = {
        "Accept": "application/json",
        "Authorization": "Bearer %s" % token,
        "Cosy-ClientType": COSY_CLIENT_TYPE,
        "User-Agent": "Qoder",
    }
    data = None
    if method == "POST":
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode() if body is not None else b""
    req = urllib.request.Request(API_BASE + path, data=data, headers=headers, method=method)
    # 显式禁用环境代理，保证直连（与 TeleAgent 端一致）
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=REQUEST_TIMEOUT) as resp:
            return resp.status, _loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, _loads(e.read()) or {"error": "HTTP %s" % e.code}
    except Exception as e:
        return -1, {"error": "%s: %s" % (type(e).__name__, e)}


def _loads(raw):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {}


def _is_daily_credit(cam):
    """判断某活动是否为可领取的积分类签到项。"""
    return (isinstance(cam, dict)
            and cam.get("actionType") == "CLAIM_BENEFIT"
            and (cam.get("benefit") or {}).get("kind") == "CREDITS")


# ---------------------------------------------------------------- 主流程

def checkin(claim=False):
    token, err_code, err_msg = load_token()
    if err_code:
        return (2 if err_code == "NO_AUTH" else 1), {"result": err_code, "report": err_msg}

    scode, sbody = request(PATH_CAMPAIGNS, token)
    if scode == -1:
        return 1, {"result": "NETWORK", "report": "网络不可达，签到跳过（%s）" % (
            sbody.get("error") or "")}
    if scode in (401, 403):
        return 1, {"result": "NO_SESSION",
                   "report": "登录态已失效（HTTP %s），请重新登录 Qoder 桌面端" % scode}
    if scode != 200 or not isinstance(sbody, dict):
        return 1, {"result": "ERROR", "report": "活动接口异常（HTTP %s）" % scode, "body": sbody}

    campaigns = [c for c in (sbody.get("campaigns") or []) if _is_daily_credit(c)]
    if not campaigns:
        return 0, {"result": "INACTIVE", "report": "当前无可领取的 Qoder 积分活动"}

    claimable = [c for c in campaigns if c.get("claimStatus") == "CLAIMABLE"]
    claimed = [c for c in campaigns if c.get("claimStatus") == "CLAIMED"]

    def _amt(c):
        return (c.get("benefit") or {}).get("amount")

    if not claimable:
        # 全部已领取：幂等按 ALREADY
        got = ", ".join("%s Credits" % _amt(c) for c in claimed if _amt(c) is not None)
        return 0, {"result": "ALREADY",
                   "report": "今日 Qoder 积分已领取" + ("（%s）" % got if got else ""),
                   "claimed_campaigns": [c.get("campaignKey") for c in claimed]}

    if not claim:
        total = sum(_amt(c) or 0 for c in claimable)
        return 0, {"result": "PENDING",
                   "report": "今日可领 %s Credits，尚未领取" % total,
                   "claimable_campaigns": [c.get("campaignKey") for c in claimable]}

    # 逐个领取
    total_got, done, failed = 0, [], []
    for c in claimable:
        cid = c.get("campaignId")
        ccode, cbody = request("%s/%s/claim" % (PATH_CAMPAIGNS, cid), token, method="POST")
        if ccode in (401, 403):
            return 1, {"result": "NO_SESSION",
                       "report": "登录态已失效（HTTP %s），请重新登录 Qoder 桌面端" % ccode}
        if ccode == 200 and isinstance(cbody, dict) and cbody.get("status") == "CLAIMED":
            amt = (cbody.get("benefit") or {}).get("amount") or _amt(c) or 0
            total_got += amt
            done.append((c.get("campaignKey"), amt, cbody.get("replayed")))
        else:
            msg = (cbody.get("error") or cbody.get("message")
                   or json.dumps(cbody, ensure_ascii=False)[:120]) if isinstance(cbody, dict) else str(cbody)
            failed.append((c.get("campaignKey"), ccode, msg))

    if done and not failed:
        # 全部 replayed 说明之前已领过
        all_replayed = all(r for _, _, r in done)
        result = "ALREADY" if all_replayed else "CLAIMED"
        verb = "今日已领过" if all_replayed else "成功领取"
        return 0, {"result": result,
                   "report": "%s %s Credits（%s）" % (verb, total_got,
                             "、".join("%s" % k for k, _, _ in done)),
                   "credits": total_got}
    if done and failed:
        return 1, {"result": "ERROR",
                   "report": "部分领取失败：成功 %s Credits，失败 %d 项（%s）" % (
                       total_got, len(failed), "；".join("%s:%s" % (k, m) for k, _, m in failed))}
    return 1, {"result": "ERROR",
               "report": "领取失败：%s" % "；".join("%s(HTTP %s):%s" % (k, c, m) for k, c, m in failed)}


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else "auto"
    try:
        if action in ("auto", "claim"):
            code, out = checkin(claim=True)
        elif action == "status":
            code, out = checkin(claim=False)
        else:
            code, out = 2, {"result": "ERROR",
                            "report": "未知命令：%s（可用：auto / status / claim）" % action}
    except Exception as e:
        code, out = 2, {"result": "ERROR",
                        "report": "脚本运行异常（%s: %s）" % (type(e).__name__, e)}
    emit(out)
    return code


if __name__ == "__main__":
    sys.exit(main())
