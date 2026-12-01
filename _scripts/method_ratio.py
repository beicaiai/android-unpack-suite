#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""统计 smali 空方法占比 —— 二代抽取壳的核心判据

用法:
    python3 method_ratio.py smali_dir [smali_dir2 ...]
    python3 method_ratio.py --dex classes.dex          # 先反汇编再统计

判据:
    ratio <  5%   → 方法体基本完整
    ratio > 10%   → 有抽取特征，继续打点追路径
    ratio > 40%   → 典型抽取型壳
"""
import sys, os, re, glob, subprocess, tempfile, shutil

BODY_KW = re.compile(r'\b(invoke-\w+|move\S*|const\S*|new-\w+|iput\S*|iget\S*|sput\S*|sget\S*|'
                     r'return-\w+|if-\w+|goto\S*|add\S*|sub\S*|mul\S*|div\S*|xor\S*|and\S*|or\S*|'
                     r'cmp\S*|throw|check-cast|instance-of|monitor-\w+|array-length|fill-array-data)\b')
META = re.compile(r'^\s*\.(method|end method|line|local|param|annotation|end annotation|prologue|'
                  r'registers|locals|source|class|super|implements|field|catch|catchall)\b.*$', re.M)


def scan_dir(d):
    tot = empty = 0
    empties = []
    for f in glob.glob(os.path.join(d, "**", "*.smali"), recursive=True):
        try:
            s = open(f, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        for m in re.findall(r'\.method[\s\S]*?\.end method', s):
            tot += 1
            body = META.sub('', m)
            if not BODY_KW.search(body):
                empty += 1
                if len(empties) < 5:
                    name = re.search(r'\.method[^\n]*\n?', m)
                    empties.append(os.path.basename(f) + " :: " + (name.group(0).strip() if name else "?"))
    return tot, empty, empties


def baksmali(dex):
    out = tempfile.mkdtemp(prefix="smali_")
    for cmd in (["baksmali", "d", dex, "-o", out],
                ["java", "-jar", "baksmali.jar", "d", dex, "-o", out]):
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=600)
            if r.returncode == 0:
                return out
        except Exception:
            continue
    return None


def main(argv):
    if not argv:
        print(__doc__); return 1
    tmp = None
    targets = []
    if "--dex" in argv:
        dex = argv[argv.index("--dex") + 1]
        tmp = baksmali(dex)
        if not tmp:
            print("[!] baksmali 失败；请确认 baksmali 在 PATH 或当前目录有 baksmali.jar")
            return 2
        targets = [tmp]
    else:
        targets = [a for a in argv if not a.startswith("--")]

    rc = 0
    try:
        for d in targets:
            if not os.path.isdir(d):
                print("[!] 不是目录: " + d); rc = 2; continue
            tot, empty, sample = scan_dir(d)
            ratio = empty / max(tot, 1)
            print("[%s] methods=%d empty=%d ratio=%.1f%%" % (d, tot, empty, ratio * 100))
            if ratio > 0.40:
                print("      → 典型抽取型壳（走 04-gen2-container）")
            elif ratio > 0.10:
                print("      → 有抽取特征，继续打业务点触发更多路径")
            else:
                print("      → 方法体基本完整")
            for s in sample:
                print("      e.g. " + s)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    return rc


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
