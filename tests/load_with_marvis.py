#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用 Marvis 自带的运行时 PromptBundle 加载指定目录，并回读给定文件，输出 JSON。

用法: <Marvis runtime python> -I load_with_marvis.py <MarvisAgent版本目录> <prompts目录> [要回读的rel路径...]
"""

import json
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
base = Path(sys.argv[1])
prompts = Path(sys.argv[2])
rels = sys.argv[3:]

sys.path.insert(0, str(base / "_internal"))
import marvis_agent  # noqa: E402,F401  触发 Nuitka 子模块注册
from ai_agent.agent.prompt_bundle import PromptBundle  # noqa: E402

bundle = PromptBundle.load(prompts)
out = {"sealed": (prompts / "manifest.enc").is_file(), "texts": {}, "errors": {}}
for rel in rels:
    try:
        out["texts"][rel] = bundle.get_text(rel) or ""
    except Exception as e:  # noqa: BLE001
        out["texts"][rel] = ""
        out["errors"][rel] = str(e)
print("###JSON###")
print(json.dumps(out, ensure_ascii=False))
