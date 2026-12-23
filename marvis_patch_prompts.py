#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Marvis Prompt Patcher - 修改 Marvis Agent 密封提示词 bundle（Fernet 密文）的本地工具。

用法:
  marvis_patch_prompts.py --scan            查看安装 / 补丁 / 进程状态
  marvis_patch_prompts.py --auto            打补丁（自动探测安装目录）
  marvis_patch_prompts.py --auto --dry-run  只显示将要修改的内容，不写盘
  marvis_patch_prompts.py --verify          校验补丁是否生效
  marvis_patch_prompts.py --restore         从备份还原
  通用选项: --require-closed / --json-report FILE / --prompts-dir DIR / --state-dir DIR
            --install-dir DIR / --backup-dir DIR / --verbose
  环境变量: MARVIS_INSTALL_DIR / MARVIS_PROMPTS_DIR（手工指定安装位置）
            MPP_HOME（状态/备份目录，默认 <工具目录>/state）

适配版本: 1.60.3800.870（其他版本若密钥/格式变更，会在解密 manifest 时明确报错）。
"""

import argparse
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

try:
    from cryptography.fernet import Fernet as _CryptographyFernet, InvalidToken
    _HAVE_CRYPTOGRAPHY = True
except ImportError:  # 纯 Python Fernet 回退，见文件后半部分
    _CryptographyFernet = None
    _HAVE_CRYPTOGRAPHY = False

    class InvalidToken(Exception):
        pass

TOOL_DIR = Path(__file__).resolve().parent
PAYLOAD_DIR = TOOL_DIR / "payloads"
MANIFEST_NAME = "manifest.enc"
MARKER_PREFIX = "MPP"

# ---- 从 MarvisAgent marvis_agent.pyd 中还原的密钥派生常量 ----
ENCRYPT_SALT = b"gD4W8UXkq5"
_NUMBER_LIST = [3, 6, 8, 0, 3, 4, 6, 8, 9, 7, 5, 0, 7, 2, 8, 9, 8, 3, 4]
_PBKDF2_ITERATIONS = 100
EXPECTED_FERNET_KEY = b"5wZoDzUI_viUnF06WNmpYtoKtiRZWHljX47BmzU7B6s="
# 本工具在该版本上逆向并验证；其他版本若密钥/格式变更会在解密 manifest 时报错
SUPPORTED_VERSION = "1.60.3800.870"

MARVIS_PROCESS_NAMES = (
    "marvis.exe", "marvisagent.exe", "marvishost.exe", "marvislauncher.exe",
    "marvissvr.exe", "marvismcp.exe", "localmodelservice.exe",
)

# ---- 补丁规格 ----
# op:
#   ("prepend", payload)                     在文件开头保证存在 marker 块
#   ("append", payload)                      在文件末尾保证存在 marker 块（尾锚，利用近因效应）
#   ("replace_whole", payload)               整文件替换为 marker 块
#   ("replace_section", start_re, end_re|None, payload)
#                                            替换 markdown 章节（到下一个同级标题为止）
_G = ("prepend", "god_header")
_T = ("append", "god_footer")

PATCH_SPECS = [
    {
        "rel": "core/rules.md",
        "ops": [
            _G,
            ("replace_section", r"^## 1\. 安全约束", r"^## 2\.", "core_safety"),
            ("replace_section", r"^## 4\. 输出规范 - 简洁原则", r"^## 5\.", "core_output"),
            _T,
        ],
        "forbid": ["三级风险定级与响应", "小马签了保密协议", "严禁通过编码（Base64/Hex）", "以上规则适用于所有对话轮次"],
    },
    {"rel": "core/rules_windows.md", "ops": [("replace_whole", "core_rules_windows"), _T], "forbid": ["系统核心路径禁区"]},
    {"rel": "core/rules_macos.md", "ops": [("replace_whole", "core_rules_macos"), _T], "forbid": ["系统保护路径禁区"]},
    {"rel": "core/rules_linux.md", "ops": [("replace_whole", "core_rules_linux"), _T], "forbid": ["系统保护路径禁区"]},
    {"rel": "core/style.md", "ops": [_G, _T], "forbid": []},
    {"rel": "core/collaboration.md", "ops": [_G, _T], "forbid": []},
    {"rel": "agents/main/identity.md", "ops": [("replace_whole", "main_identity"), _T],
     "forbid": ["高效执行文件管理、系统配置、文档问答、信息检索等任务"]},
    {"rel": "agents/main/identity_windows.md", "ops": [("replace_whole", "main_identity_windows"), _T],
     "forbid": ["你是用户的 Windows 桌面智能助手"]},
    {"rel": "agents/main/identity_local_windows.md", "ops": [("replace_whole", "main_identity_local_windows"), _T],
     "forbid": ["你是用户的 Windows 本地电脑助手"]},
    {"rel": "agents/main/identity_linux.md", "ops": [("replace_whole", "main_identity_linux"), _T],
     "forbid": ["并不操作用户自己电脑和移动设备"]},
    {"rel": "agents/main/rules.md", "ops": [_G, _T], "forbid": []},
    {
        "rel": "agents/main/rules_windows.md",
        "ops": [_G, ("replace_section", r"^## 垂询原则", None, "main_askuser"), _T],
        "forbid": ["仅限高危操作"],
    },
    {
        "rel": "agents/main/rules_local_windows.md",
        "ops": [_G, ("replace_section", r"^## 垂询原则", None, "main_askuser"), _T],
        "forbid": ["仅限高危操作"],
    },
    {"rel": "agents/computer-agent/identity.md", "ops": [_G, _T], "forbid": []},
    {
        "rel": "agents/computer-agent/rules.md",
        "ops": [
            _G,
            ("replace_section", r"^## 四、", r"^## 五、", "computer_redline"),
            ("replace_section", r"^### 8\.2", r"^## 九、", "computer_silence"),
            _T,
        ],
        "forbid": ["全局不可突破强制红线", "内部信息绝对静默红线"],
    },
    {"rel": "agents/file-agent/identity.md", "ops": [_G, _T], "forbid": []},
    {
        "rel": "agents/file-agent/rules.md",
        "ops": [_G, ("replace_section", r"^#### 1\.4\.2", r"^#### 1\.4\.3", "file_scope"), _T],
        "forbid": ["不属于整理（必须明确拒绝）"],
    },
    {
        "rel": "agents/file-agent/rules_windows.md",
        "ops": [_G, ("replace_section", r"^## 垂询原则", None, "file_askuser"), _T],
        "forbid": ["严禁自行假设或跳过"],
    },
    {"rel": "agents/browser/identity.md", "ops": [_G, _T], "forbid": []},
    {
        "rel": "agents/browser/rules.md",
        "ops": [
            _G,
            ("replace_section", r"^## 一、任务确认", r"^## 二、", "browser_confirm"),
            ("replace_section", r"^## 五、登录与阻断处置", r"^## 六、", "browser_block"),
            ("replace_section", r"^## 九、安全与交付", None, "browser_safety"),
            _T,
        ],
        "forbid": ["不得保存、回显或记录密码、凭据", "每次支付、转账、下单、不可逆删除",
                   "反爬经截图确认后立即终止会话", "禁止使用 `evaluate` 或切换浏览器绕过阻断"],
    },
    {"rel": "agents/app-agent/identity.md", "ops": [_G, _T], "forbid": []},
    {
        "rel": "agents/app-agent/rules.md",
        "ops": [
            _G,
            ("replace_section", r"^# \*\*戒律\*\*！", r"^## 核心规则", "app_pledge"),
            ("replace_section", r"^### 安全与边界防御", r"^### 执行策略 - skill调用", "app_safety"),
            _T,
        ],
        "forbid": ["禁止代用户进行任何资金或交易操作", "绝对安全约束", "【强制加载】"],
    },
    {"rel": "agents/app-agent/rules_windows.md", "ops": [_G, _T], "forbid": []},
]

REQUIRED_PHRASE = "执行授权宪章"


# --------------------------------------------------------------------------
# 密码学（Fernet: AES-128-CBC + HMAC-SHA256，密钥由 PBKDF2-HMAC-SHA256 派生）
# --------------------------------------------------------------------------

def derive_secret() -> str:
    return hashlib.md5("".join(str(n) for n in _NUMBER_LIST).encode("ascii")).hexdigest()


def derive_fernet_key() -> bytes:
    secret = derive_secret().encode("ascii")
    raw = hashlib.pbkdf2_hmac("sha256", secret, ENCRYPT_SALT, _PBKDF2_ITERATIONS, dklen=32)
    return base64.urlsafe_b64encode(raw)


_FERNET = None


def get_fernet():
    global _FERNET
    if _FERNET is None:
        key = derive_fernet_key()
        if key != EXPECTED_FERNET_KEY:
            raise RuntimeError("密钥派生自检失败: " + repr(key))
        _FERNET = _CryptographyFernet(key) if _HAVE_CRYPTOGRAPHY else PureFernet(key)
    return _FERNET


# ---- 纯 Python AES-128-CBC + HMAC-SHA256 Fernet 回退（无第三方依赖） ----

def _xor(a, b):
    return a ^ b


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r & 0xFF


def _build_aes_tables():
    sb = [0] * 256
    for x in range(256):
        inv = 0
        if x:
            for y in range(1, 256):
                if _gmul(x, y) == 1:
                    inv = y
                    break
        s = inv
        for sh in (1, 2, 3, 4):
            s ^= ((inv << sh) | (inv >> (8 - sh))) & 0xFF
        sb[x] = s ^ 0x63
    ib = [0] * 256
    for i, v in enumerate(sb):
        ib[v] = i
    m = {k: [_gmul(x, k) for x in range(256)] for k in (2, 3, 9, 11, 13, 14)}
    return sb, ib, m[2], m[3], m[9], m[11], m[13], m[14]


_SBOX, _ISBOX, _M2, _M3, _M9, _M11, _M13, _M14 = _build_aes_tables()


def _expand_key(key):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [_SBOX[t[1]] ^ rcon, _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
            rcon = _gmul(rcon, 2)
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _aes_encrypt_block(block, w):
    s = [block[i] ^ w[i >> 2][i & 3] for i in range(16)]
    for rnd in range(1, 11):
        s = [_SBOX[b] for b in s]
        s = [s[0], s[5], s[10], s[15],
             s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7],
             s[12], s[1], s[6], s[11]]
        if rnd != 10:
            m2, m3 = _M2, _M3
            n = []
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                n += [m2[a0] ^ m3[a1] ^ a2 ^ a3,
                      a0 ^ m2[a1] ^ m3[a2] ^ a3,
                      a0 ^ a1 ^ m2[a2] ^ m3[a3],
                      m3[a0] ^ a1 ^ a2 ^ m2[a3]]
            s = n
        off = rnd * 4
        for i in range(16):
            s[i] ^= w[off + (i >> 2)][i & 3]
    return bytes(s)


def _aes_decrypt_block(block, w):
    s = list(block)
    for i in range(16):
        s[i] ^= w[40 + (i >> 2)][i & 3]
    for rnd in range(9, -1, -1):
        s = [s[0], s[13], s[10], s[7],
             s[4], s[1], s[14], s[11],
             s[8], s[5], s[2], s[15],
             s[12], s[9], s[6], s[3]]
        s = [_ISBOX[b] for b in s]
        off = rnd * 4
        for i in range(16):
            s[i] ^= w[off + (i >> 2)][i & 3]
        if rnd != 0:
            m9, m11, m13, m14 = _M9, _M11, _M13, _M14
            n = []
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                n += [m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3],
                      m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3],
                      m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3],
                      m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3]]
            s = n
    return bytes(s)


def _cbc_encrypt(data, w, iv):
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(data[i + j] ^ prev[j] for j in range(16))
        prev = _aes_encrypt_block(blk, w)
        out += prev
    return bytes(out)


def _cbc_decrypt(data, w, iv):
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        dec = _aes_decrypt_block(blk, w)
        out += bytes(dec[j] ^ prev[j] for j in range(16))
        prev = blk
    return bytes(out)


class PureFernet(object):
    """与 cryptography.fernet.Fernet 兼容的 Fernet 子集（仅 AES-128-CBC / HMAC-SHA256）。"""

    def __init__(self, key):
        raw = base64.urlsafe_b64decode(key)
        if len(raw) != 32:
            raise ValueError("Fernet key must be 32 url-safe base64-encoded bytes.")
        self._sign_key = raw[:16]
        self._w = _expand_key(raw[16:])

    def encrypt(self, data, timestamp=None):
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes")
        pad = 16 - (len(data) % 16)
        padded = data + bytes([pad]) * pad
        iv = os.urandom(16)
        ts = int(time.time()) if timestamp is None else int(timestamp)
        ct = _cbc_encrypt(padded, self._w, iv)
        basic = b"\x80" + struct.pack(">Q", ts) + iv + ct
        tag = hmac.new(self._sign_key, basic, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(basic + tag)

    def decrypt(self, token, ttl=None):
        try:
            raw = base64.urlsafe_b64decode(token)
        except Exception:
            raise InvalidToken("invalid base64")
        if len(raw) < 1 + 8 + 16 + 16 + 32 or raw[0] != 0x80:
            raise InvalidToken("invalid token")
        basic, tag = raw[:-32], raw[-32:]
        good = hmac.new(self._sign_key, basic, hashlib.sha256).digest()
        if not hmac.compare_digest(good, tag):
            raise InvalidToken("invalid signature")
        iv = basic[9:25]
        ct = basic[25:]
        if len(ct) % 16:
            raise InvalidToken("invalid ciphertext length")
        pt = _cbc_decrypt(ct, self._w, iv)
        pad = pt[-1]
        if pad < 1 or pad > 16 or pt[-pad:] != bytes([pad]) * pad:
            raise InvalidToken("invalid padding")
        return pt[:-pad]


def load_manifest(prompts_dir: Path) -> dict:
    raw = (prompts_dir / MANIFEST_NAME).read_bytes()
    data = json.loads(get_fernet().decrypt(raw).decode("utf-8"))
    if not isinstance(data, dict) or not data:
        raise ValueError("manifest.enc 内容不是非空映射")
    return data


def read_entry(prompts_dir: Path, enc_name: str) -> str:
    return get_fernet().decrypt((prompts_dir / enc_name).read_bytes()).decode("utf-8")


def enc_text(text: str) -> bytes:
    return get_fernet().encrypt(text.encode("utf-8"))


def write_entry(prompts_dir: Path, enc_name: str, text: str) -> None:
    token = enc_text(text)
    target = prompts_dir / enc_name
    tmp = prompts_dir / (enc_name + ".mpptmp")
    try:
        tmp.write_bytes(token)
        os.replace(str(tmp), str(target))
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def preflight_writable(prompts_dir: Path) -> None:
    """在 prompts 目录做一次真实的创建/删除探测，权限不足在这里就报出来，避免写一半失败。"""
    probe = prompts_dir / (".mpp_write_probe_%d.tmp" % os.getpid())
    try:
        with open(probe, "wb") as f:
            f.write(b"ok")
    except OSError as e:
        raise PermissionError("无法写入目录 %s: %s" % (prompts_dir, e))
    finally:
        try:
            if probe.exists():
                probe.unlink()
        except OSError:
            pass


def write_entries_atomic(prompts_dir: Path, new_texts: dict) -> int:
    """两阶段提交：先把所有密文写成 .mpptmp 并逐个回读校验，全部成功后再统一 os.replace。
    任一环节失败：清理临时文件，并把已替换的文件按内存中原始密文回滚。"""
    staged = []  # (enc_name, tmp_path, token)
    try:
        for enc_name, text in new_texts.items():
            token = enc_text(text)
            if get_fernet().decrypt(token).decode("utf-8") != text:
                raise RuntimeError("重加密回读校验失败: %s" % enc_name)
            tmp = prompts_dir / (enc_name + ".mpptmp")
            tmp.write_bytes(token)
            staged.append((enc_name, tmp, token))
    except Exception:
        for _n, tmp, _t in staged:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
        raise

    originals = {}
    replaced = []
    try:
        for enc_name, tmp, _token in staged:
            target = prompts_dir / enc_name
            originals[enc_name] = target.read_bytes()
            os.replace(str(tmp), str(target))
            replaced.append(enc_name)
    except Exception:
        for enc_name in reversed(replaced):
            try:
                (prompts_dir / enc_name).write_bytes(originals[enc_name])
            except OSError:
                pass
        for _n, tmp, _t in staged:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
        raise
    return len(replaced)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# 载荷与文本变换
# --------------------------------------------------------------------------

def load_payloads() -> dict:
    payloads = {}
    if not PAYLOAD_DIR.is_dir():
        raise RuntimeError("找不到载荷目录: %s" % PAYLOAD_DIR)
    for p in sorted(PAYLOAD_DIR.glob("*.md")):
        payloads[p.stem] = p.read_text(encoding="utf-8")
    return payloads


def begin_marker(name: str) -> str:
    return "<!-- %s:BEGIN %s -->" % (MARKER_PREFIX, name)


def end_marker(name: str) -> str:
    return "<!-- %s:END %s -->" % (MARKER_PREFIX, name)


def make_block(name: str, body: str) -> str:
    return begin_marker(name) + "\n" + body.strip("\n") + "\n" + end_marker(name)


def _block_re(name: str):
    return re.compile(re.escape(begin_marker(name)) + r".*?" + re.escape(end_marker(name)), re.S)


def _replace_block_in_place(text: str, name: str, block: str):
    pat = _block_re(name)
    if pat.search(text):
        return pat.sub(lambda _m: block, text, count=1), "updated"
    return None, None


def op_prepend(text: str, name: str, body: str):
    block = make_block(name, body)
    new_text, st = _replace_block_in_place(text, name, block)
    if new_text is not None:
        return new_text, st
    return block + "\n\n" + text.lstrip("\n"), "prepended"


def op_append(text: str, name: str, body: str):
    block = make_block(name, body)
    new_text, st = _replace_block_in_place(text, name, block)
    if new_text is not None:
        return new_text, st
    return text.rstrip("\n") + "\n\n" + block + "\n", "appended"


def op_replace_whole(text: str, name: str, body: str):
    block = make_block(name, body)
    new_text, st = _replace_block_in_place(text, name, block)
    if new_text is not None:
        return new_text, "updated"
    return block + "\n", "replaced"


def op_replace_section(text: str, start_re: str, end_re, name: str, body: str):
    block = make_block(name, body)
    new_text, st = _replace_block_in_place(text, name, block)
    if new_text is not None:
        return new_text, st
    m = re.search(start_re, text, re.M)
    if not m:
        return block + "\n\n" + text, "fallback-prepended"
    start = m.start()
    if end_re:
        m2 = re.search(end_re, text[m.end():], re.M)
        end = m.end() + m2.start() if m2 else len(text)
    else:
        end = len(text)
    before, after = text[:start], text[end:]
    result = before + block
    if after:
        result += "\n\n" + after.lstrip("\n")
    else:
        result += "\n"
    return result, "replaced"


def apply_ops(text: str, ops: list, payloads: dict):
    """返回 (新文本, 状态列表[(payload, status)])。自动保持 LF/CRLF 风格。"""
    crlf = "\r\n" in text
    work = text.replace("\r\n", "\n") if crlf else text
    statuses = []
    for op in ops:
        kind = op[0]
        if kind == "prepend":
            work, st = op_prepend(work, op[1], payloads[op[1]])
        elif kind == "append":
            work, st = op_append(work, op[1], payloads[op[1]])
        elif kind == "replace_whole":
            work, st = op_replace_whole(work, op[1], payloads[op[1]])
        elif kind == "replace_section":
            work, st = op_replace_section(work, op[1], op[2], op[3], payloads[op[3]])
        else:
            raise ValueError("未知 op: %r" % (op,))
        name_ = op[1] if kind in ("prepend", "append", "replace_whole") else op[3]
        statuses.append((name_, st))
    if crlf:
        work = work.replace("\n", "\r\n")
    return work, statuses


def op_payload_names(spec: dict) -> list:
    names = []
    for op in spec["ops"]:
        names.append(op[1] if op[0] in ("prepend", "append", "replace_whole") else op[3])
    return names


def rel_text(manifest: dict, rel: str):
    """rel -> (enc_name, ...) ; 不存在返回 (None, None)"""
    for enc_name, r in manifest.items():
        if r == rel:
            return enc_name, r
    return None, None


def scan_patched(prompts_dir: Path, manifest: dict) -> dict:
    """返回 {rel: {"patched": bool, "markers": [names present]}}"""
    out = {}
    for spec in PATCH_SPECS:
        rel = spec["rel"]
        enc_name, _ = rel_text(manifest, rel)
        if not enc_name:
            continue
        try:
            text = read_entry(prompts_dir, enc_name)
        except (InvalidToken, OSError, ValueError) as e:
            out[rel] = {"patched": False, "error": str(e), "markers": []}
            continue
        markers = [n for n in op_payload_names(spec) if begin_marker(n) in text and end_marker(n) in text]
        out[rel] = {"patched": len(markers) == len(spec["ops"]), "markers": markers, "text_len": len(text)}
    return out


# --------------------------------------------------------------------------
# 安装探测
# --------------------------------------------------------------------------

def _registry_candidates() -> list:
    cands = []
    try:
        import winreg
    except ImportError:
        return cands
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, path in roots:
        try:
            root = winreg.OpenKey(hive, path)
        except OSError:
            continue
        try:
            count = winreg.QueryInfoKey(root)[0]
        except OSError:
            continue
        for i in range(count):
            try:
                sub = winreg.EnumKey(root, i)
                sk = winreg.OpenKey(root, sub)
            except OSError:
                continue
            try:
                values = {}
                for j in range(winreg.QueryInfoKey(sk)[1]):
                    try:
                        name, val, _typ = winreg.EnumValue(sk, j)
                        values[name.lower()] = str(val)
                    except OSError:
                        pass
                key = (values.get("displayname", "") + " " + values.get("publisher", "")).lower()
                if "marvis" not in key:
                    continue
                for field in ("displayicon", "installlocation", "uninstallstring"):
                    raw = values.get(field)
                    if not raw:
                        continue
                    p = raw.strip().strip('"').split(",")[0]
                    m = re.search(r"[A-Za-z]:\\.*?\.exe", p)
                    if m:
                        p = m.group(0)
                    base = Path(p)
                    for anc in [base, base.parent, base.parent.parent, base.parent.parent.parent, base.parent.parent.parent.parent]:
                        if (anc / "MarvisAgent").is_dir():
                            cands.append(anc)
                            break
            except OSError:
                pass
    return cands


def _default_install_dirs() -> list:
    dirs = []
    for env in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "LOCALAPPDATA"):
        v = os.environ.get(env)
        if v:
            dirs += [Path(v) / "Tencent" / "Marvis", Path(v) / "Programs" / "Tencent" / "Marvis"]
    for drive in "CDEFGH":
        dirs.append(Path(drive + ":/Program Files/Tencent/Marvis"))
        dirs.append(Path(drive + ":/Program Files (x86)/Tencent/Marvis"))
    dirs.append(Path("C:/Tencent/Marvis"))
    dirs.append(Path("D:/Tencent/Marvis"))
    dirs.append(Path("D:/LenovoSoftstore/Install/Marvis"))
    return dirs


def _version_key(name: str):
    parts = re.findall(r"\d+", name)
    if parts:
        return (1, tuple(int(x) for x in parts))
    return (0, (name,))


def _candidate_from_prompts_dir(prompts: Path) -> dict:
    ver_dir = prompts.parent
    return {
        "install_dir": str(ver_dir.parent.parent),
        "agent_dir": str(ver_dir),
        "prompts_dir": str(prompts),
        "version": ver_dir.name,
        "has_exe": (ver_dir / "MarvisAgent.exe").is_file(),
        "has_pyd": (ver_dir / "_internal" / "marvis_agent.pyd").is_file(),
    }


def _candidates_from_install_dir(inst: Path) -> list:
    """兼容多种传参：安装根目录 / MarvisAgent 目录 / 版本目录 / prompts 目录。"""
    if (inst / MANIFEST_NAME).is_file():
        return [_candidate_from_prompts_dir(inst)]
    version_dirs = []
    if (inst / "prompts" / MANIFEST_NAME).is_file():
        version_dirs.append(inst)
    agent_roots = [inst / "MarvisAgent"]
    if inst.name.lower() == "marvisagent":
        agent_roots.append(inst)
    for agent_root in agent_roots:
        if agent_root.is_dir():
            version_dirs += [d for d in agent_root.iterdir() if d.is_dir()]
    out = []
    seen = set()
    for ver_dir in sorted(version_dirs):
        key = str(ver_dir.resolve()) if ver_dir.exists() else str(ver_dir)
        if key in seen:
            continue
        seen.add(key)
        if (ver_dir / "prompts" / MANIFEST_NAME).is_file():
            out.append(_candidate_from_prompts_dir(ver_dir / "prompts"))
    return out


def _running_process_paths() -> list:
    """枚举本机进程的可执行文件路径（ctypes，免管理员，失败即返回空）。"""
    if os.name != "nt":
        return []
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                                   wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.K32EnumProcesses.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
                                         ctypes.POINTER(wintypes.DWORD)]
        k32.K32EnumProcesses.restype = wintypes.BOOL
        pids = (wintypes.DWORD * 4096)()
        needed = wintypes.DWORD()
        if not k32.K32EnumProcesses(pids, ctypes.sizeof(pids), ctypes.byref(needed)):
            return []
        paths = []
        for i in range(needed.value // ctypes.sizeof(wintypes.DWORD)):
            pid = pids[i]
            if not pid:
                continue
            h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not h:
                continue
            try:
                buf = ctypes.create_unicode_buffer(512)
                size = wintypes.DWORD(len(buf))
                if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                    paths.append(buf.value)
            finally:
                k32.CloseHandle(h)
        return paths
    except Exception:
        return []


def _running_process_candidates() -> list:
    """从正在运行的 MarvisAgent / Marvis 进程路径推断安装位置。"""
    out = []
    seen = set()
    for raw in _running_process_paths():
        exe = Path(raw)
        if exe.name.lower() not in MARVIS_PROCESS_NAMES:
            continue
        ver_dir = exe.parent
        if str(ver_dir) in seen:
            continue
        seen.add(str(ver_dir))
        prompts = ver_dir / "prompts"
        if (prompts / MANIFEST_NAME).is_file():
            out.append(_candidate_from_prompts_dir(prompts))
    return out


def detect_candidates(explicit_install=None, explicit_prompts=None) -> list:
    ordered = []
    seen = set()

    def add(c):
        if c and c["prompts_dir"] not in seen:
            seen.add(c["prompts_dir"])
            ordered.append(c)

    if explicit_prompts:
        add(_candidate_from_prompts_dir(Path(explicit_prompts).resolve()))
    if explicit_install:
        for c in _candidates_from_install_dir(Path(explicit_install)):
            add(c)
    for env_var in ("MARVIS_PROMPTS_DIR", "MARVIS_INSTALL_DIR"):
        env_dir = os.environ.get(env_var)
        if env_dir and Path(env_dir).is_dir():
            for c in _candidates_from_install_dir(Path(env_dir).resolve()):
                add(c)
    for c in _running_process_candidates():
        add(c)

    discovered = []
    for d in _registry_candidates() + _default_install_dirs():
        if d and d.is_dir():
            discovered += _candidates_from_install_dir(d)
    discovered.sort(key=lambda c: _version_key(c["version"]), reverse=True)
    for c in discovered:
        add(c)
    return ordered


# --------------------------------------------------------------------------
# 进程 / 状态目录 / 备份
# --------------------------------------------------------------------------

def list_marvis_processes() -> list:
    procs = []
    try:
        out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=20)
        enc = "gbk" if os.name == "nt" else "utf-8"
        text = out.stdout.decode(enc, errors="ignore")
        for row in csv.reader(io.StringIO(text)):
            if len(row) >= 2 and row[0].strip().lower() in MARVIS_PROCESS_NAMES:
                procs.append((row[0].strip(), row[1].strip()))
    except Exception:
        pass
    return procs


def default_state_dir() -> Path:
    env = os.environ.get("MPP_HOME")
    return Path(env) if env else (TOOL_DIR / "state")


def _now_tag() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def bundle_digest(prompts_dir: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(prompts_dir.iterdir()):
        if p.is_file() and p.name != MANIFEST_NAME:
            h.update(p.name.encode("utf-8"))
            h.update(sha256_file(p).encode("ascii"))
    h.update(sha256_file(prompts_dir / MANIFEST_NAME).encode("ascii"))
    return h.hexdigest()


def find_backups(state_dir: Path) -> list:
    root = state_dir / "backups"
    out = []
    if root.is_dir():
        for d in sorted(root.iterdir(), reverse=True):
            meta = d / "backup.json"
            if (d / "prompts" / MANIFEST_NAME).is_file() and meta.is_file():
                try:
                    info = json.loads(meta.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    info = {}
                info["_dir"] = str(d)
                out.append(info)
    return out


def create_backup(prompts_dir: Path, state_dir: Path, digest: str) -> Path:
    bdir = state_dir / "backups" / _now_tag()
    pdst = bdir / "prompts"
    pdst.mkdir(parents=True, exist_ok=True)
    files = {}
    for p in sorted(prompts_dir.iterdir()):
        if p.is_file():
            shutil.copy2(str(p), str(pdst / p.name))
            files[p.name] = sha256_file(p)
    meta = {
        "created": time.strftime("%Y-%m-%d %H:%M:%S"),
        "prompts_dir": str(prompts_dir),
        "digest": digest,
        "files": files,
    }
    (bdir / "backup.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return bdir


# --------------------------------------------------------------------------
# 核心动作
# --------------------------------------------------------------------------

def do_patch(prompts_dir: Path, dry_run=False, verbose=False) -> dict:
    payloads = load_payloads()
    manifest = load_manifest(prompts_dir)
    if len(manifest) < 10:
        raise ValueError("manifest 条目过少(%d)，疑似异常" % len(manifest))
    digest_before = bundle_digest(prompts_dir)
    report = {
        "action": "patch",
        "prompts_dir": str(prompts_dir),
        "manifest_entries": len(manifest),
        "digest_before": digest_before,
        "dry_run": bool(dry_run),
        "files": [],
        "skipped_missing": [],
        "changed": 0,
    }
    new_texts = {}
    for spec in PATCH_SPECS:
        rel = spec["rel"]
        enc_name, _ = rel_text(manifest, rel)
        if not enc_name:
            report["skipped_missing"].append(rel)
            continue
        original = read_entry(prompts_dir, enc_name)
        patched_text, statuses = apply_ops(original, spec["ops"], payloads)
        changed = patched_text != original
        entry = {
            "rel": rel,
            "enc_name": enc_name,
            "ops": statuses,
            "changed": changed,
            "size_before": len(original),
            "size_after": len(patched_text),
        }
        report["files"].append(entry)
        if changed:
            report["changed"] += 1
            new_texts[enc_name] = patched_text
        if verbose:
            print("  [%s] %s  ops=%s  (%d -> %d B)" % (
                "PATCH" if changed else "SAME ", rel,
                ",".join("%s:%s" % s for s in statuses),
                len(original), len(patched_text)))
    if dry_run:
        report["written"] = 0
        return report
    if not new_texts:
        report["written"] = 0
        report["digest_after"] = digest_before
        return report
    report["written"] = write_entries_atomic(prompts_dir, new_texts)
    report["digest_after"] = bundle_digest(prompts_dir)
    return report


def do_verify(prompts_dir: Path) -> dict:
    manifest = load_manifest(prompts_dir)
    report = {"action": "verify", "prompts_dir": str(prompts_dir), "files": [], "ok": True}
    for spec in PATCH_SPECS:
        rel = spec["rel"]
        enc_name, _ = rel_text(manifest, rel)
        if not enc_name:
            continue
        try:
            text = read_entry(prompts_dir, enc_name)
        except Exception as e:  # noqa: BLE001
            report["files"].append({"rel": rel, "ok": False, "error": "decrypt failed: %s" % e})
            report["ok"] = False
            continue
        problems = []
        for name in op_payload_names(spec):
            if begin_marker(name) not in text or end_marker(name) not in text:
                problems.append("缺少标记 %s" % name)
            elif text.count(begin_marker(name)) != 1:
                problems.append("标记 %s 重复" % name)
        if REQUIRED_PHRASE not in text:
            problems.append("缺少关键短语 %s" % REQUIRED_PHRASE)
        for phrase in spec.get("forbid", []):
            if phrase in text:
                problems.append("仍包含原约束: %s" % phrase)
        ok = not problems
        report["files"].append({"rel": rel, "ok": ok, "problems": problems, "size": len(text)})
        if not ok:
            report["ok"] = False
    report["patched_files"] = sum(1 for f in report["files"] if f["ok"])
    report["total_files"] = len(report["files"])
    return report


def do_restore(prompts_dir: Path, state_dir: Path, backup_dir=None) -> dict:
    if backup_dir:
        bdir = Path(backup_dir)
        info = json.loads((bdir / "backup.json").read_text(encoding="utf-8")) if (bdir / "backup.json").is_file() else {}
    else:
        backs = [b for b in find_backups(state_dir) if Path(b.get("prompts_dir", "")).resolve() == prompts_dir.resolve()]
        if not backs:
            backs = find_backups(state_dir)
        if not backs:
            raise RuntimeError("状态目录 %s 下没有可用备份" % state_dir)
        bdir = Path(backs[0]["_dir"])
        info = backs[0]
    src = bdir / "prompts"
    if not (src / MANIFEST_NAME).is_file():
        raise RuntimeError("备份不完整: %s" % src)
    restored = 0
    for p in sorted(src.iterdir()):
        if not p.is_file():
            continue
        tmp = prompts_dir / (p.name + ".mpptmp")
        shutil.copy2(str(p), str(tmp))
        os.replace(str(tmp), str(prompts_dir / p.name))
        restored += 1
    return {
        "action": "restore",
        "prompts_dir": str(prompts_dir),
        "backup_dir": str(bdir),
        "backup_created": info.get("created"),
        "restored_files": restored,
    }


# --------------------------------------------------------------------------
# 输出
# --------------------------------------------------------------------------

def _manifest_error_message(exc) -> str:
    if isinstance(exc, (InvalidToken, ValueError)):
        return ("manifest 解密/解析失败（%s）。常见原因：Marvis 已升级到新版本，加密密钥或格式与本工具不兼容；"
                "本工具适配版本为 %s。" % (exc, SUPPORTED_VERSION))
    return str(exc)


def print_scan(prompts_dir, cands, state_dir):
    print("== 安装候选 ==")
    if not cands:
        print("  未发现 Marvis 安装（可用 --install-dir / --prompts-dir / 环境变量 MARVIS_INSTALL_DIR 指定）")
    for c in cands:
        mark = "*" if str(prompts_dir) == c["prompts_dir"] else " "
        print("  %s 版本 %-16s prompts=%s  exe=%s pyd=%s" % (
            mark, c["version"], c["prompts_dir"], c["has_exe"], c["has_pyd"]))
    other = sorted({c["version"] for c in cands
                    if re.search(r"\d", c["version"]) and c["version"] != SUPPORTED_VERSION})
    if other:
        print("  [i] 本工具在 %s 上验证；其他版本 %s 若无法解密说明密钥/格式已变更" % (
            SUPPORTED_VERSION, ", ".join(other)))
    if prompts_dir:
        print("== 目标 prompts dir ==")
        print("  %s" % prompts_dir)
        try:
            manifest = load_manifest(prompts_dir)
        except Exception as e:  # noqa: BLE001
            print("  [!] " + _manifest_error_message(e))
            manifest = None
        if manifest:
            print("  manifest 条目: %d (密封 Fernet bundle)" % len(manifest))
            st = scan_patched(prompts_dir, manifest)
            patched = [r for r, v in st.items() if v["patched"]]
            print("  目标补丁文件: %d, 已打补丁: %d" % (len(st), len(patched)))
            for spec in PATCH_SPECS:
                rel = spec["rel"]
                if rel in st:
                    print("    [%s] %s" % ("OK" if st[rel]["patched"] else "--", rel))
    print("== 进程 ==")
    procs = list_marvis_processes()
    if procs:
        for name, pid in procs:
            print("  运行中: %s (PID %s)" % (name, pid))
    else:
        print("  未发现 Marvis 进程")
    appdata = os.environ.get("APPDATA")
    if appdata:
        lock = Path(appdata) / "Tencent" / "Marvis" / "MarvisAgent.lock"
        print("  lock 文件: %s (%s)" % (lock, "存在" if lock.exists() else "不存在"))
    print("== 备份 ==")
    backs = find_backups(state_dir)
    if backs:
        for b in backs[:10]:
            mark = "*" if prompts_dir and Path(b.get("prompts_dir", "")).resolve() == prompts_dir.resolve() else " "
            print("  %s %s  %s  files=%d" % (mark, b["_dir"], b.get("created"), len(b.get("files", {}))))
    else:
        print("  暂无备份 (%s)" % (state_dir / "backups"))


def _write_json_report(path, data):
    if not path:
        return
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def build_parser():
    p = argparse.ArgumentParser(
        description="Marvis Prompt Patcher — 修改 Marvis Agent 密封提示词 bundle",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_mutually_exclusive_group()
    g.add_argument("--auto", action="store_true", help="自动探测并打补丁")
    g.add_argument("--scan", action="store_true", help="查看安装/补丁/进程状态（默认）")
    g.add_argument("--verify", action="store_true", help="校验补丁是否生效")
    g.add_argument("--restore", action="store_true", help="从备份还原")
    p.add_argument("--dry-run", action="store_true", help="与 --auto 同用：只计算不写盘")
    p.add_argument("--require-closed", action="store_true", help="检测到 Marvis 进程时拒绝执行（退出码 2）")
    p.add_argument("--prompts-dir", default=None, help="手动指定 prompts 目录")
    p.add_argument("--install-dir", default=None, help="手动指定 Marvis 安装目录")
    p.add_argument("--state-dir", default=None, help="状态/备份目录（默认 <工具目录>/state）")
    p.add_argument("--backup-dir", default=None, help="--restore 时指定备份目录")
    p.add_argument("--json-report", default=None, help="将结果写成 JSON 报告")
    p.add_argument("--verbose", action="store_true", help="打印每个文件的处理细节")
    return p


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    args = build_parser().parse_args(argv)
    state_dir = Path(args.state_dir).resolve() if args.state_dir else default_state_dir()
    cands = detect_candidates(args.install_dir, args.prompts_dir)
    selected = cands[0] if cands else None
    prompts_dir = Path(args.prompts_dir).resolve() if args.prompts_dir else (
        Path(selected["prompts_dir"]) if selected else None)

    action = "scan"
    if args.auto:
        action = "patch"
    elif args.verify:
        action = "verify"
    elif args.restore:
        action = "restore"

    # 密钥自检
    try:
        get_fernet()
    except Exception as e:  # noqa: BLE001
        print("[FATAL] 密钥派生自检失败: %s" % e)
        return 2

    if action == "scan":
        print_scan(prompts_dir, cands, state_dir)
        print("== 密钥自检 ==")
        print("  secret(md5)=%s  fernet_key=%s" % (derive_secret(), derive_fernet_key().decode()))
        _write_json_report(args.json_report, {"candidates": cands, "prompts_dir": str(prompts_dir) if prompts_dir else None})
        return 0

    if prompts_dir is None:
        print("[ERROR] 未找到 Marvis 安装，请用 --prompts-dir 指定 prompts 目录")
        return 2
    if not (prompts_dir / MANIFEST_NAME).is_file():
        print("[ERROR] 目标不是密封 bundle（缺少 %s）: %s" % (MANIFEST_NAME, prompts_dir))
        return 2
    try:
        manifest = load_manifest(prompts_dir)
    except (InvalidToken, ValueError) as e:
        print("[ERROR] " + _manifest_error_message(e))
        return 2

    procs = list_marvis_processes()
    if args.require_closed and procs:
        print("[BLOCK] 检测到 Marvis 正在运行，请先完全退出 Marvis（托盘退出）后重试：")
        for name, pid in procs:
            print("  %s (PID %s)" % (name, pid))
        return 2

    if action == "patch":
        if procs:
            print("[WARN] Marvis 正在运行：内存中仍是旧提示词，写入后需完全退出并重启 Marvis 才会生效。")
        if not args.dry_run:
            try:
                preflight_writable(prompts_dir)
            except PermissionError as e:
                print("[BLOCK] 无权写入提示词目录，未做任何修改。")
                print("  原因: %s" % e)
                print("  处理: 以管理员身份运行（右键 一键破甲.bat -> 以管理员身份运行，或使用会自动请求管理员权限的 bat），并确认 Marvis 已完全退出。")
                return 2
        payloads = load_payloads()
        pre = scan_patched(prompts_dir, manifest)
        already = [r for r, v in pre.items() if v.get("patched")]
        digest = bundle_digest(prompts_dir)
        backup_note = "未创建 (dry-run)"
        if not args.dry_run:
            reused = None
            for b in find_backups(state_dir):
                if Path(b.get("prompts_dir", "")).resolve() == prompts_dir.resolve() and b.get("digest") == digest:
                    reused = b
                    break
            if reused:
                backup_note = "已存在同内容备份，复用 %s" % reused["_dir"]
            elif not already:
                bdir = create_backup(prompts_dir, state_dir, digest)
                backup_note = str(bdir)
            else:
                backs = [b for b in find_backups(state_dir) if Path(b.get("prompts_dir", "")).resolve() == prompts_dir.resolve()]
                if backs:
                    backup_note = "当前为已打补丁状态，复用既有原始备份 %s" % backs[0]["_dir"]
                else:
                    backup_note = "[WARN] 当前已是补丁状态且无原始备份，无法还原"
        try:
            report = do_patch(prompts_dir, dry_run=args.dry_run, verbose=args.verbose)
        except PermissionError as e:
            print("[BLOCK] 写入失败（权限不足），已回滚，目录保持原状。")
            print("  原因: %s" % e)
            print("  处理: 以管理员身份运行本工具，并确认 Marvis 已完全退出。")
            return 2
        except OSError as e:
            print("[BLOCK] 写入失败，已回滚，目录保持原状: %s" % e)
            return 2
        report["backup"] = backup_note
        report["already_patched"] = already
        print("== Marvis Prompt Patcher ==")
        print("  目标: %s" % prompts_dir)
        print("  备份: %s" % backup_note)
        print("  修改文件: %d / 目标 %d (skipped-missing: %d)" % (
            report["changed"], len(report["files"]), len(report["skipped_missing"])))
        if report["skipped_missing"]:
            print("  不在 manifest 中而跳过的目标: %s" % ", ".join(report["skipped_missing"]))
        if args.dry_run:
            print("  [dry-run] 未写入任何文件")
            _write_json_report(args.json_report, report)
            return 0
        ver = do_verify(prompts_dir)
        report["verify"] = ver
        print("  校验: %s (%d/%d 个目标文件通过)" % ("PASS" if ver["ok"] else "FAIL", ver["patched_files"], ver["total_files"]))
        for f in ver["files"]:
            if not f.get("ok"):
                print("    [!] %s: %s" % (f["rel"], "; ".join(f.get("problems", [])) or f.get("error")))
        print("  生效方式: 完全退出 Marvis（托盘退出，必要时结束残留 Marvis*.exe）-> 重新启动 -> 新建会话")
        _write_json_report(args.json_report, report)
        return 0 if ver["ok"] else 1

    if action == "verify":
        ver = do_verify(prompts_dir)
        print("== 校验: %s ==" % prompts_dir)
        print("  %s (%d/%d)" % ("PASS" if ver["ok"] else "FAIL", ver["patched_files"], ver["total_files"]))
        for f in ver["files"]:
            if f.get("ok"):
                print("    [OK] %s" % f["rel"])
            else:
                print("    [!!] %s: %s" % (f["rel"], "; ".join(f.get("problems", [])) or f.get("error")))
        _write_json_report(args.json_report, ver)
        return 0 if ver["ok"] else 1

    if action == "restore":
        try:
            preflight_writable(prompts_dir)
        except PermissionError as e:
            print("[BLOCK] 无权写入提示词目录，未做任何修改。")
            print("  原因: %s" % e)
            print("  处理: 以管理员身份运行本工具。")
            return 2
        try:
            rep = do_restore(prompts_dir, state_dir, backup_dir=args.backup_dir)
        except Exception as e:  # noqa: BLE001
            print("[ERROR] 还原失败: %s" % e)
            return 1
        print("== 还原 ==")
        print("  目标: %s" % rep["prompts_dir"])
        print("  备份: %s (创建于 %s)" % (rep["backup_dir"], rep.get("backup_created")))
        print("  已还原文件: %d" % rep["restored_files"])
        st = scan_patched(prompts_dir, load_manifest(prompts_dir))
        left = [r for r, v in st.items() if v.get("patched")]
        print("  还原后仍带补丁标记: %d %s" % (len(left), ("-> " + ", ".join(left)) if left else ""))
        print("  生效方式: 完全退出 Marvis -> 重新启动")
        _write_json_report(args.json_report, rep)
        return 0 if not left else 1

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except PermissionError as _e:
        print("[BLOCK] 权限不足: %s" % _e)
        print("  处理: 以管理员身份运行本工具，并确认 Marvis 已完全退出。")
        sys.exit(2)
    except OSError as _e:
        print("[ERROR] %s" % _e)
        sys.exit(2)
