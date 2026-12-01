#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
兼容别名 → key_scan.py

历史原因：早期文档（04-gen2-container / 05-dex-rebuild）里写的是
`sm4_key_scan.py`，后来脚本统一改名成 `key_scan.py`（因为它同时支持 SM4 和 AES）。
为了老文档里的命令仍可直接复制粘贴执行，保留这个名字做转发。

新写的文档请用 key_scan.py。
"""
import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _here)

from key_scan import main  # noqa: E402

# --- 输出编码引导（UTF-8 控制台，防乱码/防 UnicodeEncodeError）---
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
try:
    from _enc import setup as _enc_setup
    _enc_setup()
except Exception:
    pass
# --- end ---

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
