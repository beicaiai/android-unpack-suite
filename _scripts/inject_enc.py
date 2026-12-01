#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""给 _scripts 下所有脚本注入 _enc.setup() 引导（幂等，可重复跑）"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

GUARD = "# --- 输出编码引导（UTF-8 控制台，防乱码/防 UnicodeEncodeError）---"


def inject_py(path):
    src = open(path, encoding="utf-8").read()
    if GUARD in src:
        return "skip"

    m = re.search(r'^if __name__ == ["\']__main__["\']:', src, re.M)
    if not m:
        return "no-main"

    block = (
        GUARD + "\n"
        "import os as _os, sys as _sys\n"
        "_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))\n"
        "try:\n"
        "    from _enc import setup as _enc_setup\n"
        "    _enc_setup()\n"
        "except Exception:\n"
        "    pass\n"
        "# --- end ---\n\n"
    )
    src = src[:m.start()] + block + src[m.start():]
    open(path, "w", encoding="utf-8", newline="").write(src)
    return "ok"


def main():
    results = {}
    for fn in sorted(os.listdir(HERE)):
        if not fn.endswith(".py") or fn in ("_enc.py", "inject_enc.py"):
            continue
        results[fn] = inject_py(os.path.join(HERE, fn))

    for fn, r in results.items():
        mark = {"ok": "注入", "skip": "已有", "no-main": "[X] 无入口"}.get(r, r)
        print("  %-22s %s" % (fn, mark))

    bad = [f for f, r in results.items() if r == "no-main"]
    print("\n合计 %d 个，注入 %d，跳过 %d，失败 %d"
          % (len(results),
             sum(1 for r in results.values() if r == "ok"),
             sum(1 for r in results.values() if r == "skip"),
             len(bad)))
    return 0 if not bad else 3


# --- 输出编码引导（本脚本把自己排除在注入范围外，必须手写）---
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
try:
    from _enc import setup as _enc_setup
    _enc_setup()
except Exception:
    pass
# --- end ---


if __name__ == "__main__":
    sys.exit(main())
