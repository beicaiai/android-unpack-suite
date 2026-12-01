#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""跨 Agent 平台一键安装器

把本包的 20 个技能装到不同 Agent 平台的技能目录，并做安装后校验。

用法:
    python3 install.py                    # 自动探测平台并安装
    python3 install.py --list             # 只列出探测到的平台
    python3 install.py --target dsh       # 指定平台
    python3 install.py --target dsh --dry-run
    python3 install.py --uninstall        # 从所有探测到的平台卸载
    python3 install.py --verify           # 只校验已安装内容

支持的平台与目录:
    dsh        ~/.dsh/skills
    claude     ~/.claude/skills
    codex      ~/.codex/skills
    cursor     ~/.cursor/skills
    gemini     ~/.gemini/skills
    generic    <--dir 指定的目录

安装策略:
    每个技能复制成 <目标目录>/<技能 name>/，含 SKILL.md 与其需要的资源。
    安装后逐个校验：frontmatter 可解析、name 唯一、正文有「何时使用」「完成判据」。
"""
import os
import sys
import json
import shutil
import argparse

HERE = os.path.dirname(os.path.abspath(__file__))
# 本脚本放在包根目录：技能目录就是自己所在目录；
# 若被放到别处（如 _build/），则回退到 ./android-unpack-suite
SUITE = HERE if os.path.isdir(os.path.join(HERE, "01-shell-detect")) \
        else os.path.join(HERE, "android-unpack-suite")

PLATFORMS = {
    "dsh": os.path.expanduser("~/.dsh/skills"),
    "claude": os.path.expanduser("~/.claude/skills"),
    "codex": os.path.expanduser("~/.codex/skills"),
    "cursor": os.path.expanduser("~/.cursor/skills"),
    "gemini": os.path.expanduser("~/.gemini/skills"),
    "windsurf": os.path.expanduser("~/.windsurf/skills"),
    "cline": os.path.expanduser("~/.cline/skills"),
}

REQUIRED = ("何时使用", "完成判据")


def read_fm(path):
    """返回 (name, description) 或 (None, None)"""
    try:
        text = open(path, encoding="utf-8").read()
    except Exception:
        return None, None
    if not text.startswith("---"):
        return None, None
    end = text.find("\n---", 3)
    if end < 0:
        return None, None
    fm = text[3:end]
    name = desc = None
    for line in fm.splitlines():
        if line.startswith("name:"):
            name = line.split(":", 1)[1].strip()
        elif line.startswith("description:"):
            desc = line.split(":", 1)[1].strip()
    body = text[end + 4:]
    missing = [s for s in REQUIRED if s not in body]
    return name, (desc, missing)


def discover():
    found = {}
    for k, v in PLATFORMS.items():
        if os.path.isdir(v):
            found[k] = v
    return found


def list_skills():
    if not os.path.isdir(SUITE):
        raise SystemExit(f"找不到技能目录: {SUITE}")
    out = []
    for d in sorted(os.listdir(SUITE)):
        p = os.path.join(SUITE, d, "SKILL.md")
        if os.path.isfile(p):
            name, meta = read_fm(p)
            out.append((d, name, meta))
    return out


def do_install(target_dir, dry_run=False):
    skills = list_skills()
    if not skills:
        raise SystemExit("包里没有技能")
    os.makedirs(target_dir, exist_ok=True)
    installed = []
    for d, name, meta in skills:
        if not name:
            print(f"  [!] 跳过 {d}：frontmatter 不可解析")
            continue
        src = os.path.join(SUITE, d)
        dst = os.path.join(target_dir, name)
        if dry_run:
            print(f"  [dry] {d} -> {dst}")
            installed.append(name)
            continue
        if os.path.isdir(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst)
        installed.append(name)
        print(f"  [+] {name}")

    # 脚本单独放一份，方便统一调用
    scripts_src = os.path.join(SUITE, "_scripts")
    if os.path.isdir(scripts_src) and not dry_run:
        dst_scripts = os.path.join(target_dir, "_android-unpack-scripts")
        if os.path.isdir(dst_scripts):
            shutil.rmtree(dst_scripts)
        shutil.copytree(scripts_src, dst_scripts,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        print(f"  [+] 脚本 -> {dst_scripts}")
    return installed


def do_verify(target_dir):
    print(f"[*] 校验 {target_dir}")
    if not os.path.isdir(target_dir):
        print("  [!] 目录不存在"); return 1
    problems = 0
    names = {}
    count = 0
    for d in sorted(os.listdir(target_dir)):
        p = os.path.join(target_dir, d, "SKILL.md")
        if not os.path.isfile(p):
            continue
        name, meta = read_fm(p)
        count += 1
        if not name:
            print(f"  [!] {d}: frontmatter 不可解析"); problems += 1; continue
        if name in names:
            print(f"  [!] {d}: name 与 {names[name]} 重复"); problems += 1
        names[name] = d
        desc, missing = meta
        if not desc or len(desc) < 20:
            print(f"  [!] {name}: description 过短"); problems += 1
        if missing:
            print(f"  [!] {name}: 缺小节 {missing}"); problems += 1
    print(f"[=] 共 {count} 个技能，问题 {problems} 个")
    return 0 if problems == 0 else 1


def do_uninstall(target_dir):
    skills = list_skills()
    n = 0
    for d, name, meta in skills:
        if not name:
            continue
        dst = os.path.join(target_dir, name)
        if os.path.isdir(dst):
            shutil.rmtree(dst); n += 1
            print(f"  [-] {name}")
    ds = os.path.join(target_dir, "_android-unpack-scripts")
    if os.path.isdir(ds):
        shutil.rmtree(ds); n += 1
        print("  [-] 脚本目录")
    print(f"[=] 卸载 {n} 项")


def main():
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--target", default=None)
    ap.add_argument("--dir", default=None)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--uninstall", action="store_true")
    ap.add_argument("-h", "--help", action="store_true")
    a = ap.parse_args()

    if a.help:
        print(__doc__); return 0

    found = discover()
    if a.list:
        print("探测到的平台：")
        for k, v in found.items():
            print(f"  {k:10} {v}")
        if not found:
            print("  （未探测到，用 --dir 指定目录）")
        return 0

    # 解析目标目录
    if a.dir:
        targets = {"custom": a.dir}
    elif a.target:
        if a.target not in PLATFORMS:
            print(f"[!] 未知平台 {a.target}，可选: {', '.join(PLATFORMS)}"); return 2
        targets = {a.target: PLATFORMS[a.target]}
    elif a.verify:
        # 只校验本包自身，不去碰平台上其它技能
        targets = {"本包": SUITE}
    else:
        targets = found
        if not targets:
            print("[!] 未探测到任何平台。请用 --dir 指定安装目录，例如：")
            print("    python install.py --dir ./skills"); return 2

    rc = 0
    for label, d in targets.items():
        print(f"\n===== {label}: {d} =====")
        if a.verify:
            rc |= do_verify(d)
        elif a.uninstall:
            do_uninstall(d)
        else:
            do_install(d, a.dry_run)
            if not a.dry_run:
                rc |= do_verify(d)
    return rc


# --- 输出编码引导（UTF-8 控制台，防乱码/防 UnicodeEncodeError）---
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "_scripts"))
try:
    from _enc import setup as _enc_setup
    _enc_setup()
except Exception:
    pass
# --- end ---
if __name__ == "__main__":
    sys.exit(main())
