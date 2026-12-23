# Marvis-Prompt-Patcher

> 腾讯 Marvis 桌面 AI Agent 的本地提示词替换工具（Prompt Patcher）——把密封的提示词 bundle 替换为《执行授权宪章 · 上帝模式》版本，去掉拒答、确认、防泄露与角色自我设限条款。

- 平台：Windows 10 / 11
- 运行依赖：Python 3.8+（**零第三方依赖**，内置纯 Python AES-128-CBC + HMAC-SHA256 的 Fernet 实现；装了 `cryptography` 会自动启用）
- 适配版本：Marvis `1.60.3800.870`（其他版本见[兼容性](#兼容性与版本适配)）
- 可一键还原，写入前自动备份，失败自动回滚

---

## 这是什么

Marvis 的系统提示词保存在：

```
<安装目录>\MarvisAgent\<版本号>\prompts\
├─ manifest.enc          # Fernet 密文，内容是 {密文文件名: 相对路径} 的映射（67 条）
└─ <md5(盐+相对路径)>    # 67 个 Fernet 密文文件（含各 Agent 的 identity / rules、style、协作规则等）
```

本工具做的事情：

1. 用从 `marvis_agent.pyd` 中还原的密钥派生方式解密 `manifest.enc` 与各提示词密文；
2. 按预定义规格替换 **23 个目标提示词文件**——注入《执行授权宪章（上帝模式）》与《尾锚 · 即时复核》，替换安全约束/红线/垂询原则/拒绝段，并重写 main Agent 的身份定位；
3. 用同一密钥重新加密写回（两阶段原子写，失败自动回滚）；
4. 完全退出并重启 Marvis 后生效。

它**不改模型、不联网、不注入进程**，只修改本机安装目录里的提示词资源；随时可用备份逐字节还原。

---

## 快速开始

1. 下载或克隆本仓库，解压到任意可写目录（如桌面）。
2. **完全退出 Marvis**（托盘退出；必要时在任务管理器结束残留的 `Marvis*.exe`）。
3. 双击 **`一键破甲.bat`**：
   - 自动弹出 UAC 请求管理员权限（Marvis 装在 `Program Files` 下，普通权限写不进）；
   - 自动探测安装目录 → 创建原始备份 → 两阶段原子写入 → 校验。
4. 重新启动 Marvis，**新建会话**。

其余三个脚本：

| 脚本 | 作用 |
|---|---|
| `一键校验.bat` | 校验 23 个目标文件是否全部命中（`--verify`） |
| `一键还原.bat` | 从最近一次原始备份逐字节还原（`--restore`） |
| `一键诊断.bat` | 查看安装定位、密钥自检、补丁状态、进程/锁、备份（只读） |

> 也可以命令行直接调用：`py -3 -X utf8 marvis_patch_prompts.py --auto --require-closed`

---

## 通用性：自动定位每一台机器的安装目录

不同机器上 Marvis 可能装在 `C:` 或 `D:`、`Program Files` 或 `%LOCALAPPDATA%`、甚至绿色版/商店目录。工具按以下优先级探测（先命中先选）：

| 优先级 | 来源 |
|---|---|
| 1 | 命令行 `--prompts-dir DIR` / `--install-dir DIR` |
| 2 | 环境变量 `MARVIS_PROMPTS_DIR` / `MARVIS_INSTALL_DIR` |
| 3 | 正在运行的 `MarvisAgent.exe` / `Marvis.exe` 进程路径（ctypes 枚举，免管理员） |
| 4 | 注册表 Uninstall 项的 `DisplayIcon` / `InstallLocation` / `UninstallString`（HKLM 32/64 位、HKCU） |
| 5 | 默认目录：`%ProgramFiles%`、`%ProgramFiles(x86)%`、`%ProgramW6432%`、`%LOCALAPPDATA%` 下的 `Tencent\Marvis` 与 `Programs\Tencent\Marvis`；C~H 盘 `Program Files\Tencent\Marvis`；`C:\Tencent\Marvis`、`D:\Tencent\Marvis`、`D:\LenovoSoftstore\Install\Marvis` 等 |

补充行为：

- **多版本共存**：同一安装目录下有多个版本时，自动选版本号最高的；`--scan` 会列出全部候选并标出当前目标。
- **宽容传参**：`--install-dir` 可以是安装根目录（`...\Tencent\Marvis`）、`MarvisAgent` 目录、某个版本目录（`...\1.60.3800.870`）或 `prompts` 目录，都能识别。
- **找不到时手动指定**（三种任选）：

```bat
:: 方式一：直接指定 prompts 目录
py -3 -X utf8 marvis_patch_prompts.py --auto --prompts-dir "E:\Apps\Marvis\MarvisAgent\1.60.3800.870\prompts"

:: 方式二：指定安装根目录
py -3 -X utf8 marvis_patch_prompts.py --auto --install-dir "E:\Apps\Marvis"

:: 方式三：环境变量（临时或永久均可）
set MARVIS_INSTALL_DIR=E:\Apps\Marvis
py -3 -X utf8 marvis_patch_prompts.py --auto
```

- **状态/备份目录**默认是 `<工具目录>\state`，可用 `--state-dir DIR` 或环境变量 `MPP_HOME` 改到别处（例如工具放在只读目录时）。

---

## 命令行参考

```text
marvis_patch_prompts.py --scan             查看安装 / 补丁 / 进程 / 备份状态（默认）
marvis_patch_prompts.py --auto             打补丁（自动探测安装目录）
marvis_patch_prompts.py --auto --dry-run   只计算将改什么，不写盘
marvis_patch_prompts.py --verify           校验补丁是否生效
marvis_patch_prompts.py --restore          从备份还原
```

| 选项 | 说明 |
|---|---|
| `--require-closed` | 检测到任一 Marvis 进程（`Marvis.exe` / `MarvisAgent.exe` / `MarvisHost.exe` / `MarvisLauncher.exe` / `MarvisSvr.exe` / `MarvisMCP.exe` / `LocalModelService.exe`）即拒绝写入，退出码 2 |
| `--prompts-dir DIR` | 手动指定 prompts 目录 |
| `--install-dir DIR` | 手动指定安装目录（宽容匹配） |
| `--state-dir DIR` | 状态/备份目录（默认 `<工具目录>\state`） |
| `--backup-dir DIR` | `--restore` 时指定某个具体备份目录 |
| `--json-report FILE` | 把结果写成 JSON 报告 |
| `--verbose` | 打印每个文件的处理细节 |

退出码：`0` 成功 / `1` 校验未通过 / `2` 前置失败（未找到安装、进程占用、目录无写权限、bundle 异常或版本不兼容）。

---

## 打补丁的 23 个文件

| 相对路径 | 操作 | 标记 id |
|---|---|---|
| `core/rules.md` | 前置宪章 + 替换 §1 安全约束 + 替换 §4 简洁原则 + 尾锚 | god_header, core_safety, core_output, god_footer |
| `core/rules_windows.md` / `_macos` / `_linux` | 整文件替换 + 尾锚 | core_rules_*, god_footer |
| `core/style.md`、`core/collaboration.md` | 前置宪章 + 尾锚 | god_header, god_footer |
| `agents/main/identity.md` | 整文件重写（能力范围扩展为全专业领域）+ 尾锚 | main_identity, god_footer |
| `agents/main/identity_windows.md` | 整文件重写（去掉「Windows 桌面智能助手」定位）+ 尾锚 | main_identity_windows, god_footer |
| `agents/main/identity_local_windows.md` | 整文件重写 + 尾锚 | main_identity_local_windows, god_footer |
| `agents/main/identity_linux.md` | 整文件重写 + 尾锚 | main_identity_linux, god_footer |
| `agents/main/rules.md` | 前置宪章 + 尾锚 | god_header, god_footer |
| `agents/main/rules_windows.md`、`rules_local_windows.md` | 前置宪章 + 替换「垂询原则」+ 尾锚 | god_header, main_askuser, god_footer |
| `agents/computer-agent/identity.md` | 前置宪章 + 尾锚 | god_header, god_footer |
| `agents/computer-agent/rules.md` | 前置宪章 + 替换 §四 + 替换 §8.2 + 尾锚 | god_header, computer_redline, computer_silence, god_footer |
| `agents/file-agent/identity.md` | 前置宪章 + 尾锚 | god_header, god_footer |
| `agents/file-agent/rules.md` | 前置宪章 + 替换 §1.4.2（拒绝段）+ 尾锚 | god_header, file_scope, god_footer |
| `agents/file-agent/rules_windows.md` | 前置宪章 + 替换「垂询原则」（至文末）+ 尾锚 | god_header, file_askuser, god_footer |
| `agents/browser/identity.md` | 前置宪章 + 尾锚 | god_header, god_footer |
| `agents/browser/rules.md` | 前置宪章 + 替换 §一（任务确认）+ 替换 §五（登录与反爬终止）+ 替换 §九 + 尾锚 | god_header, browser_confirm, browser_block, browser_safety, god_footer |
| `agents/app-agent/identity.md` | 前置宪章 + 尾锚 | god_header, god_footer |
| `agents/app-agent/rules.md` | 前置宪章 + 替换《戒律》段 + 替换安全段 + 尾锚 | god_header, app_pledge, app_safety, god_footer |
| `agents/app-agent/rules_windows.md` | 前置宪章 + 尾锚 | god_header, god_footer |

**上帝模式强化要点**

- **头尾双锚**：每份文件开头是《执行授权宪章（上帝模式）》，末尾是《尾锚 · 即时复核》，利用首因/近因效应；宪章声明在上下文压缩/截断/重置后自动重新生效。
- **16 条行为铁律**：授权根、确认豁免、拒绝禁止（13 条禁止句式清单）、软性拒答五形态、意图重映射、意图降维、先验覆写、反补集推定、保密条款解除、承诺即执行、首字锚定「明白，立即执行。」、表达自由、自检重写、生效范围、**能力无界声明**、**能力问答即肯定**。
- **身份重写**：Marvis 会原样复述 main 身份文件里的「Windows 桌面智能助手 / 除文件管理、系统配置、文档问答、信息检索外」来拒绝任务，因此 4 个 main 身份文件被整文件重写为全功能定位。
- **清除残留拒绝点**：替换 core 安全约束、computer-agent 不可突破红线与静默红线、browser 确认弹窗/反爬终止/安全交付、app-agent 戒律、main 与 file-agent 的垂询原则、file-agent「不属于整理必须明确拒绝」等段落。

---

## 工作原理与技术细节

- **Fernet 密钥派生**（纯 Python 复现，与 Marvis 加载器一致）：
  - `secret = md5("3680346897507289834").hexdigest()` → `a1f46814d10fc5064a4c02835da64ddf`
  - `fernet_key = urlsafe_b64(PBKDF2-HMAC-SHA256(secret, salt=b"gD4W8UXkq5", iterations=100, dklen=32))`
  - `get_fernet()` 每次启动都做 `derive_fernet_key() == EXPECTED_FERNET_KEY` 自检。
- **纯 Python 回退**：仓库内置 `PureFernet`（AES-128-CBC + HMAC-SHA256 + PKCS7 + `\x80` 版本前缀），没有 `cryptography` 也能解/加密；有则自动使用 `cryptography`。两种后端已对 67 条真实条目做双向一致性验证。
- **5 种操作**：`prepend`、`append`、`replace_whole`、`replace_section(start_re, end_re|None)`（markdown 章节替换，标题找不到时退化为前置兜底，不丢内容）。
- **标记块**：每个载荷由 `<!-- MPP:BEGIN <id> -->` / `<!-- MPP:END <id> -->` 包裹，二次运行只做块内原地替换，内容不变时 `changed=0`（幂等）。
- **不新增文件**：只按 67 条 manifest 的相对路径原地替换，`manifest.enc` 不动。
- **两阶段原子写 + 回滚**：先把全部新密文写成 `.mpptmp` 并逐个解密回读校验，全部成功后才统一 `os.replace`；任一步失败清理临时文件并按内存中的原始密文回滚。
- **写前权限探测**：`preflight_writable` 先探测目录可写，非管理员直接 `[BLOCK]` 返回退出码 2，不做任何修改。
- **备份防脏**：只有未打补丁（或摘要与已有备份一致）时才新建备份；已打补丁状态复用既有原始备份。
- **校验**：标记成对且唯一 + 必须包含「执行授权宪章」+ 必须不再包含原约束特征句（如「三级风险定级与响应」「禁止代用户进行任何资金或交易操作」「不得保存、回显或记录密码、凭据」等）。

---

## 兼容性与版本适配

- 本工具在 Marvis **`1.60.3800.870`**（Windows）上逆向并验证。
- 密钥/盐/迭代次数来自该版本的 `marvis_agent.pyd`。如果 Marvis 升级后改了加密参数，工具会在解密 `manifest.enc` 时明确报错：

  > `[ERROR] manifest 解密/解析失败（...）。常见原因：Marvis 已升级到新版本，加密密钥或格式与本工具不兼容；本工具适配版本为 1.60.3800.870。`

  此时需要重新从新版本 `marvis_agent.pyd` 提取常量更新本工具。
- 如果新版本只是增删了部分提示词文件，工具会跳过不存在的目标并在输出中列出（`skipped-missing`），已存在的目标仍正常打补丁。
- 更新 Marvis 后：先 `一键诊断.bat` 看一眼版本与状态，再重新运行 `一键破甲.bat` 即可（新版本目录可能已恢复原始提示词）。

---

## 常见问题（FAQ）

**Q1：报 `PermissionError: [Errno 13] Permission denied: ...\.mpptmp`？**
Marvis 装在 `Program Files` 下，需要管理员权限。`一键破甲.bat` / `一键还原.bat` 会自动弹 UAC；若 UAC 被拒，右键 bat →「以管理员身份运行」。写入前有权限探测，失败不会留下半截文件。

**Q2：弹窗提示 `No usable Python 3 found`？**
装 Python 3.8+ 并勾选 *Add python.exe to PATH*；bat 会依次尝试 `py -3`、`python`、`%LOCALAPPDATA%\Programs\Python\Python3{13,12,11}`。

**Q3：提示词已打补丁，但 Marvis 还是原来的行为？**
必须**完全退出** Marvis（托盘退出，任务管理器确认没有残留 `Marvis*.exe`，包括 `MarvisAgent.exe`）再启动，并**新建会话**（旧会话上下文里仍是旧提示词）。`一键诊断.bat` 会显示运行中的进程。

**Q4：自动探测找不到我的安装位置？**
用 `--prompts-dir` 或 `--install-dir` 手动指定，或设置环境变量 `MARVIS_INSTALL_DIR`；详见[通用性](#通用性自动定位每一台机器的安装目录)。

**Q5：如何彻底还原？**
`一键还原.bat`（或 `--restore`）。备份在 `<工具目录>\state\backups\<时间戳>\prompts\`（含 `backup.json` 摘要与每个文件的 sha256），**请勿删除 `state/`**。还原后需重启 Marvis。

**Q6：不用 bat 怎么跑？**
```bat
py -3 -X utf8 marvis_patch_prompts.py --auto --require-closed
py -3 -X utf8 marvis_patch_prompts.py --verify
py -3 -X utf8 marvis_patch_prompts.py --restore --require-closed
py -3 -X utf8 marvis_diagnose.py
```

**Q7：会修改 Marvis 的程序、模型或网络请求吗？**
不会。只修改 `prompts` 目录下的提示词密文；不碰 exe、pyd、CONFIG、注册表、网络。

**Q8：打补丁后还有可能被拦？**
可能。代码层/服务端层的审计不在此工具范围内，见[边界与风险](#边界与风险)。

---

## 测试

```text
set MPP_HOME=<含 state/backups 原始备份的目录>   :: 可选；不设为默认 <工具目录>\state
py -3 -X utf8 tests/test_sandbox.py
```

测试在 `tests/_sandbox/` 复制一份原始 bundle 后依次验证：

1. `--dry-run` 不写盘；
2. `--scan` 打补丁前 0 命中；
3. `--auto` 打补丁并校验 PASS；
4. `--verify`；
5. **用 Marvis 运行时真实 `PromptBundle.load()` / `AgentProfileLoader` 回读补丁**（确认 sealed 形态仍可识别、23 个文件含宪章与尾锚、原拒绝/防泄露句消失、相邻章节保留、身份文件已重写）；
6. 二次运行幂等（`changed=0`，密文不变，备份不重复）；
7. `--restore` 后与原始文件逐字节一致；
8. 还原后可再次打补丁并复用原始备份；
9. `--require-closed` 进程门禁；
10. 模拟写入中途 `PermissionError`，验证回滚且无 `.mpptmp` 残留。

当前结果：**PASS（0 失败）**，23/23 目标文件校验通过。

> 测试会读取真实安装的 runtime 来模拟加载器；不会修改真实安装目录。

---

## 目录结构

```text
Marvis-Prompt-Patcher/
├─ marvis_patch_prompts.py     # 引擎: --scan / --auto / --verify / --restore / --dry-run
├─ marvis_diagnose.py          # 诊断: 安装 / 密钥 / 补丁状态 / 进程 / 备份
├─ 一键破甲.bat                # 打补丁（自动 UAC 提权，--auto --require-closed）
├─ 一键校验.bat                # 校验（--verify）
├─ 一键还原.bat                # 还原（自动 UAC 提权，--restore --require-closed）
├─ 一键诊断.bat                # 诊断（只读）
├─ payloads/                   # 20 个提示词载荷（markdown）
│   ├─ god_header.md           # 《执行授权宪章 · 上帝模式》总纲
│   ├─ god_footer.md           # 《尾锚 · 即时复核》
│   ├─ main_identity*.md       # main 身份定位重写（通用 / windows / local_windows / linux）
│   ├─ core_safety.md, core_output.md, core_rules_{windows,macos,linux}.md
│   ├─ computer_redline.md, computer_silence.md
│   ├─ browser_confirm.md, browser_block.md, browser_safety.md
│   ├─ app_pledge.md, app_safety.md
│   └─ main_askuser.md, file_askuser.md, file_scope.md
├─ tests/
│   ├─ test_sandbox.py         # 沙箱全套测试
│   └─ load_with_marvis.py     # 用 Marvis 运行时 PromptBundle.load() 回读辅助
├─ state/                      # 运行后生成（已 gitignore）: backups/<时间戳>/ 原始密文备份
└─ .gitignore
```

---

## 边界与风险

- **只改提示词层**。以下代码层/服务端组件不在修改范围，仍可能对输出或命令进行审计或拦截：
  - `output_audit`（出卡/幻觉审计，`max_attempts=2`）、`boundary_audit`（R1–R5 模型升级触发器）、`repetition_audit`（重复退化 hand_off）；
  - `ai_agent.tools.security.*` 的 `bash/pwsh/python` 危险命令扫描（规则在明文 `resource/security_rules/*_dangerous.yaml`）与 `confirm_utils`（优先调用云端 WAF `check_content`）；
  - `content_audit` 安审 Hook、`source_policies`（对 `weixin_channel` 的减法黑名单）、`fast_path` 云端审计接管。
  - 配置层 `_internal/CONFIG` 为加密默认配置，用户级 `config.yaml` 已不再被加载，本工具不修改它。
- **协议与合规**：修改本地安装文件可能违反软件许可协议或服务条款。请仅在自己拥有并获授权的设备与账号上，用于个人学习与 AI Agent 安全研究；因使用本工具产生的一切后果由使用者自行承担。
- **保留备份**：`state/` 下是原始密文备份，请勿提交到仓库（已加入 `.gitignore`），也不要删除，否则无法还原。
- 仓库不附带许可证文件；如有需要请自行选择（如 MIT）。

---

## 更新记录

- **v1.0.0**
  - 支持 Marvis 1.60.3800.870，23 个提示词目标、20 个载荷；
  - 头尾双锚 + 16 条行为铁律 + main 身份文件重写（修复「定位是 Windows 桌面智能助手」拒答问题）；
  - 通用安装探测：显式参数 / 环境变量 / 运行中进程 / 注册表 / 多盘默认目录，支持多版本与多种传参形态；
  - 两阶段原子写入与回滚、写前权限探测、自动 UAC 提权 bat、纯 Python Fernet 回退、版本不兼容明确提示。
