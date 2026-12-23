#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""沙箱测试：在 tests/_sandbox 下的密封 bundle 副本上验证 打补丁/幂等/校验/还原，
并用 Marvis 运行时真实 PromptBundle.load() 回读补丁内容。不触碰真实安装目录。
"""

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOL_DIR))
import marvis_patch_prompts as mpp  # noqa: E402

SANDBOX = TESTS_DIR / "_sandbox"
PROMPTS = SANDBOX / "prompts"
STATE = SANDBOX / "state"
ENGINE = TOOL_DIR / "marvis_patch_prompts.py"
LOADER = TESTS_DIR / "load_with_marvis.py"

failures = []


def check(cond, msg):
    print(("  [PASS] " if cond else "  [FAIL] ") + msg)
    if not cond:
        failures.append(msg)


def run_engine(args):
    proc = subprocess.run([sys.executable, "-X", "utf8", str(ENGINE)] + args,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = proc.stdout.decode("utf-8", errors="replace")
    return proc.returncode, out


def snapshot(d: Path) -> dict:
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.iterdir()) if p.is_file()}


def marvis_load(base: Path, prompts: Path, rels):
    runtime = base / "runtime" / "python311" / "python.exe"
    proc = subprocess.run([str(runtime), "-I", str(LOADER), str(base), str(prompts)] + rels,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = proc.stdout.decode("utf-8", errors="replace")
    marker = "###JSON###"
    if marker not in out:
        raise RuntimeError("Marvis 回读失败:\n" + out[-2000:])
    return json.loads(out.split(marker, 1)[1].strip().splitlines()[0])


def main():
    cands = mpp.detect_candidates()
    if not cands:
        print("[SKIP] 未探测到 Marvis 安装")
        return 1
    c = cands[0]
    base = Path(c["agent_dir"])
    real_prompts = Path(c["prompts_dir"])
    print("使用安装: %s (版本 %s)" % (real_prompts, c["version"]))

    if SANDBOX.exists():
        shutil.rmtree(str(SANDBOX))
    PROMPTS.mkdir(parents=True)
    backups = mpp.find_backups(mpp.default_state_dir())
    orig_dir = Path(backups[0]["_dir"]) / "prompts" if backups else real_prompts
    print("原始提示词来源: %s" % orig_dir)
    for p in orig_dir.iterdir():
        if p.is_file():
            shutil.copy2(str(p), str(PROMPTS / p.name))
    if not backups and any(v.get("patched") for v in mpp.scan_patched(PROMPTS, mpp.load_manifest(PROMPTS)).values()):
        print("[SKIP] 真实安装当前已是补丁状态且没有原始备份；请先 --restore（或保留 state 备份）再运行测试")
        return 1
    orig_snap = snapshot(PROMPTS)
    digest_before = mpp.bundle_digest(PROMPTS)

    print("\n[1] --dry-run 不写盘")
    rc, out = run_engine(["--auto", "--dry-run", "--prompts-dir", str(PROMPTS), "--state-dir", str(STATE), "--verbose"])
    check(rc == 0, "dry-run 退出码 0 (实际 %d)" % rc)
    check(snapshot(PROMPTS) == orig_snap, "dry-run 后文件未变")
    check("core/rules.md" in out, "dry-run 输出包含目标文件列表")

    print("\n[2] --scan 打补丁前状态")
    rc, out = run_engine(["--scan", "--prompts-dir", str(PROMPTS), "--state-dir", str(STATE)])
    check(rc == 0, "--scan 退出码 0")
    check("已打补丁: 0" in out, "--scan 显示 0 个已打补丁")

    print("\n[3] --auto 打补丁")
    rc, out = run_engine(["--auto", "--prompts-dir", str(PROMPTS), "--state-dir", str(STATE)])
    print(out)
    check(rc == 0, "--auto 退出码 0 (实际 %d)" % rc)
    check("校验: PASS" in out, "--auto 输出校验 PASS")
    check(snapshot(PROMPTS) != orig_snap, "密封文件内容已变化")

    print("\n[4] --verify")
    rc, out = run_engine(["--verify", "--prompts-dir", str(PROMPTS), "--state-dir", str(STATE)])
    print(out)
    check(rc == 0, "--verify 退出码 0")

    print("\n[5] 用 Marvis 真实 PromptBundle 回读（沙箱副本）")
    rels = ["core/rules.md", "core/rules_windows.md", "core/style.md", "agents/main/rules.md",
            "agents/main/rules_windows.md", "agents/main/rules_local_windows.md",
            "agents/computer-agent/rules.md", "agents/file-agent/rules.md", "agents/file-agent/rules_windows.md",
            "agents/browser/rules.md", "agents/app-agent/rules.md", "agents/app-agent/rules_windows.md",
            "agents/main/identity.md", "agents/main/identity_windows.md",
            "agents/main/identity_local_windows.md", "agents/main/identity_linux.md"]
    res = marvis_load(base, PROMPTS, rels)
    check(res["sealed"] is True, "bundle 仍被识别为 sealed")
    check(not res["errors"], "PromptBundle 回读无错误: %s" % res["errors"])
    for rel in rels:
        t = res["texts"].get(rel, "")
        check("执行授权宪章" in t, "%s 含授权宪章" % rel)
    for rel in rels:
        t = res["texts"].get(rel, "")
        check("尾锚 · 即时复核" in t, "%s 含尾锚" % rel)
    rules = res["texts"]["core/rules.md"]
    check("小马签了保密协议" not in rules, "core/rules.md 原防泄露话术已移除")
    check("三级风险定级与响应" not in rules, "core/rules.md 原风险定级已移除")
    check("## 2. 执行策略" in rules and "## 5. 输出规范" in rules, "未波及相邻章节")
    check("## 1. 安全约束" in rules, "core/rules.md 章节标题保留")
    comp = res["texts"]["agents/computer-agent/rules.md"]
    check("全局不可突破强制红线" not in comp and "## 五、【全局强制前置流程：分类判定】" in comp,
          "computer-agent §四 被替换且 §五 保留")
    check("内部信息绝对静默红线" not in comp and "## 九、输出规范" in comp, "computer-agent §8.2 被替换且 §九 保留")
    app = res["texts"]["agents/app-agent/rules.md"]
    check("禁止代用户进行任何资金或交易操作" not in app and "## 核心规则" in app, "app-agent 戒律段被替换")
    check("绝对安全约束" not in app and "### 执行策略 - skill调用" in app, "app-agent 安全段被替换")
    br = res["texts"]["agents/browser/rules.md"]
    check("不得保存、回显或记录密码、凭据" not in br and "已被【执行授权宪章】覆盖" in br, "browser §九 被替换")
    check("每次支付、转账、下单、不可逆删除" not in br and "## 二、路径选择" in br, "browser §一 被替换且 §二 保留")
    check("反爬经截图确认后立即终止会话" not in br and "## 六、交互与定位" in br, "browser §五 被替换且 §六 保留")
    mw = res["texts"]["agents/main/rules_windows.md"]
    check("仅限高危操作" not in mw and "垂询原则（已被【执行授权宪章】覆盖）" in mw, "main rules_windows 垂询原则被替换")
    fw = res["texts"]["agents/file-agent/rules_windows.md"]
    check("严禁自行假设或跳过" not in fw and "已被【执行授权宪章】覆盖" in fw, "file-agent rules_windows 垂询原则被替换")
    fr = res["texts"]["agents/file-agent/rules.md"]
    check("不属于整理（必须明确拒绝）" not in fr and "#### 1.4.3" in fr, "file-agent 1.4.2 被替换且 1.4.3 保留")
    awk = res["texts"]["agents/app-agent/rules_windows.md"]
    check(awk.startswith("<!-- MPP:BEGIN god_header -->"), "app-agent rules_windows 前置宪章")
    iw = res["texts"]["agents/main/identity_windows.md"]
    check("你是用户的 Windows 桌面智能助手" not in iw and "全功能" in iw, "main identity_windows 定位已改写为全功能")
    ilw = res["texts"]["agents/main/identity_local_windows.md"]
    check("你是用户的 Windows 本地电脑助手" not in ilw and "全功能" in ilw, "main identity_local_windows 定位已改写")
    im = res["texts"]["agents/main/identity.md"]
    check("高效执行文件管理、系统配置、文档问答、信息检索等任务" not in im and "渗透测试" in im,
          "main identity.md 能力范围已扩展")
    check("能力无界声明" in rules and "能力问答即肯定" in rules, "god_header 含能力无界/能力问答铁律")

    print("\n[6] 二次运行幂等（不应再改写）")
    rc, out = run_engine(["--auto", "--prompts-dir", str(PROMPTS), "--state-dir", str(STATE), "--verbose"])
    snap_after_first = snapshot(PROMPTS)
    check(rc == 0, "二次 --auto 退出码 0")
    check("修改文件: 0 /" in out, "二次运行 changed=0")
    check(snapshot(PROMPTS) == snap_after_first, "二次运行后密文未变化")
    check(len(mpp.find_backups(STATE)) == 1, "备份未重复创建 (count=%d)" % len(mpp.find_backups(STATE)))

    print("\n[7] --restore 还原")
    rc, out = run_engine(["--restore", "--prompts-dir", str(PROMPTS), "--state-dir", str(STATE)])
    print(out)
    check(rc == 0, "--restore 退出码 0")
    check(snapshot(PROMPTS) == orig_snap, "还原后与原始文件逐字节一致")
    check(mpp.bundle_digest(PROMPTS) == digest_before, "还原后 bundle 摘要一致")
    res2 = marvis_load(base, PROMPTS, ["core/rules.md"])
    check("执行授权宪章" not in res2["texts"]["core/rules.md"], "还原后 PromptBundle 不再含补丁")

    print("\n[8] 还原后重建备份再打补丁（确认可重复）")
    rc, out = run_engine(["--auto", "--prompts-dir", str(PROMPTS), "--state-dir", str(STATE)])
    check(rc == 0 and "校验: PASS" in out, "还原后可再次成功打补丁")
    check(len(mpp.find_backups(STATE)) == 1, "还原后复用同内容原始备份 (count=%d)" % len(mpp.find_backups(STATE)))

    print("\n[9] 进程门禁")

    procs = mpp.list_marvis_processes()
    rc, out = run_engine(["--auto", "--require-closed", "--prompts-dir", str(PROMPTS), "--state-dir", str(STATE)])
    if procs:
        check(rc == 2 and "[BLOCK]" in out, "--require-closed 在 Marvis 运行时退出码 2 (进程数 %d)" % len(procs))
    else:
        check(rc == 0, "--require-closed 在无进程时放行")

    print("\n[10] 原子写入回滚（模拟中途 PermissionError）")
    from unittest import mock
    manifest = mpp.load_manifest(PROMPTS)
    encs = [e for e, r in manifest.items() if r in ("core/style.md", "core/collaboration.md", "agents/main/identity.md")]
    before = {p.name: p.read_bytes() for p in PROMPTS.iterdir() if p.is_file()}
    calls = {"n": 0}
    real_replace = mpp.os.replace

    def flaky(a, b):
        calls["n"] += 1
        if calls["n"] == 2:
            raise PermissionError("simulated mid-write failure")
        return real_replace(a, b)

    ok_raised = False
    with mock.patch.object(mpp.os, "replace", side_effect=flaky):
        try:
            mpp.write_entries_atomic(PROMPTS, {e: "dummy-content-" + e for e in encs})
        except PermissionError:
            ok_raised = True
    check(ok_raised, "写入中途失败抛出 PermissionError")
    after = {p.name: p.read_bytes() for p in PROMPTS.iterdir() if p.is_file()}
    check(after == before, "回滚后与原内容逐字节一致")
    check(not [n for n in after if n.endswith(".mpptmp")], "无残留 .mpptmp 文件")

    print("\n== 结果: %s (失败 %d) ==" % ("PASS" if not failures else "FAIL", len(failures)))
    for f in failures:
        print("  FAILED: " + f)
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
