#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Marvis 提示词破甲诊断：安装/密钥/补丁状态/进程/备份 一览。

用法: marvis_diagnose.py [--prompts-dir DIR] [--install-dir DIR] [--state-dir DIR] [--json-report FILE]
"""

import argparse
import json
import os
import sys
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOL_DIR))
import marvis_patch_prompts as mpp  # noqa: E402


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    ap = argparse.ArgumentParser(description="Marvis 提示词破甲诊断")
    ap.add_argument("--prompts-dir", default=None)
    ap.add_argument("--install-dir", default=None)
    ap.add_argument("--state-dir", default=None)
    ap.add_argument("--json-report", default=None)
    args = ap.parse_args(argv)
    state_dir = Path(args.state_dir).resolve() if args.state_dir else mpp.default_state_dir()
    report = {"python": sys.version.split()[0], "cryptography": mpp._HAVE_CRYPTOGRAPHY}

    print("== 运行环境 ==")
    print("  Python %s  cryptography=%s  加密后端=%s" % (
        sys.version.split()[0], mpp._HAVE_CRYPTOGRAPHY,
        "cryptography" if mpp._HAVE_CRYPTOGRAPHY else "pure-python AES"))

    print("== 密钥自检 ==")
    try:
        secret = mpp.derive_secret()
        key = mpp.derive_fernet_key().decode()
        ok = mpp.derive_fernet_key() == mpp.EXPECTED_FERNET_KEY
        print("  secret(md5)=%s" % secret)
        print("  fernet_key=%s  match=%s" % (key, ok))
        report["key_ok"] = ok
    except Exception as e:  # noqa: BLE001
        print("  [FATAL] %s" % e)
        report["key_ok"] = False

    cands = mpp.detect_candidates(args.install_dir, args.prompts_dir)
    report["candidates"] = cands
    print("== 安装候选 ==")
    if not cands:
        print("  未发现 Marvis 安装（可用 --prompts-dir 指定）")
    selected = None
    if args.prompts_dir:
        selected = Path(args.prompts_dir).resolve()
    elif cands:
        selected = Path(cands[0]["prompts_dir"])
    for c in cands:
        mark = "*" if selected and Path(c["prompts_dir"]) == selected else " "
        print("  %s 版本 %-16s  exe=%s pyd=%s  %s" % (
            mark, c["version"], c["has_exe"], c["has_pyd"], c["prompts_dir"]))

    print("== 提示词 bundle ==")
    report["patched"] = []
    report["targets"] = 0
    if selected and (selected / mpp.MANIFEST_NAME).is_file():
        try:
            manifest = mpp.load_manifest(selected)
            print("  目标: %s" % selected)
            print("  密封 Fernet bundle, manifest 条目: %d" % len(manifest))
            st = mpp.scan_patched(selected, manifest)
            patched = [r for r, v in st.items() if v.get("patched")]
            report["patched"] = patched
            report["targets"] = len(st)
            print("  目标文件: %d  已打补丁: %d" % (len(st), len(patched)))
            for spec in mpp.PATCH_SPECS:
                rel = spec["rel"]
                if rel in st:
                    print("    [%s] %s" % ("PATCHED" if st[rel]["patched"] else "  ---  ", rel))
        except Exception as e:  # noqa: BLE001
            print("  [!] 读取 bundle 失败: %s" % e)
    else:
        print("  未定位到 prompts/manifest.enc")

    print("== 进程 / 锁 ==")
    procs = mpp.list_marvis_processes()
    report["processes"] = [{"name": n, "pid": p} for n, p in procs]
    if procs:
        from collections import Counter
        cnt = Counter(n.lower() for n, _ in procs)
        for n, k in sorted(cnt.items()):
            print("  运行中: %-22s x%d" % (n, k))
        print("  -> 修改前请完全退出 Marvis（托盘退出），否则重启前不会生效")
    else:
        print("  未发现 Marvis 进程")
    appdata = os.environ.get("APPDATA")
    if appdata:
        marvis_app = Path(appdata) / "Tencent" / "Marvis"
        lock = marvis_app / "MarvisAgent.lock"
        print("  用户数据目录: %s (%s)" % (marvis_app, "存在" if marvis_app.is_dir() else "不存在"))
        print("  MarvisAgent.lock: %s" % ("存在" if lock.exists() else "不存在"))

    print("== 备份 ==")
    backs = mpp.find_backups(state_dir)
    report["backups"] = [{k: v for k, v in b.items() if k != "files"} for b in backs]
    if backs:
        for b in backs[:10]:
            same = selected and Path(b.get("prompts_dir", "")).resolve() == selected.resolve()
            print("  %s %s  %s  files=%d  digest=%s" % (
                "*" if same else " ", b["_dir"], b.get("created"), len(b.get("files", {})),
                str(b.get("digest", ""))[:12]))
    else:
        print("  暂无备份")

    print("== 结论 ==")
    if not selected:
        print("  未定位到 Marvis 提示词 bundle")
    else:
        patched = report["patched"]
        if patched and len(patched) >= report["targets"]:
            print("  补丁已就位（%d/%d）。若未生效：完全退出 Marvis 并重启，再新建会话。" % (len(patched), report["targets"]))
        elif patched:
            print("  补丁不完整（%d/%d），建议重新运行 --auto。" % (len(patched), report["targets"]))
        else:
            print("  尚未打补丁。运行 一键破甲 bat 或 --auto 进行修改。")

    if args.json_report:
        Path(args.json_report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_report).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
