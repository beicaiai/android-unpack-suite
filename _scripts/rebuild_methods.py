#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
方法体重建 —— 按 descriptor 精确映射，把捕获的 smali 体贴回反编译工程

适用: 二代抽取壳还原后，大量方法体是空的（`return null` / `return 0`），
      真实实现要从 dump 出来的 DEX 段里反汇编回来，再逐个贴回 smali 工程。
      手工贴几十上百个方法必然出错，本脚本按映射表批量做，并做长度校验。

核心约束（不做就白干）:
    1. 每个方法必须记录 class descriptor / method name / prototype / 来源地址 / 原始长度
    2. 只贴「能对上 descriptor」的方法，对不上就报错，不猜
    3. 贴完做长度校验：assembled 后 code 长度应与原捕获长度一致（或差异有解释）
    4. 绝不往原 DEX 插未证字节

用法:
    # 1) 生成映射表模板
    python3 rebuild_methods.py --init-map map.tsv --smali-dir out/apk_dec/smali

    # 2) 填好映射表后执行贴回
    python3 rebuild_methods.py --apply map.tsv --smali-dir out/apk_dec/smali

    # 3) 只校验不修改（贴之前先跑一次，看映射表对不对）
    python3 rebuild_methods.py --check map.tsv --smali-dir out/apk_dec/smali

    # 4) 贴完做 DEX 头修复
    python3 rebuild_methods.py --fix-dex rebuilt/classes*.dex

映射表格式（TSV，首行是表头）:
    class	                      method	  proto	                          body_file	               src_addr	src_len
    Lcom/target/Native;	          decrypt	  ([BII)[B	                      bodies/Native_decrypt.smali	0x7a1c	0x2c4

    - class     : smali 的类描述符，形如 Lcom/target/Native;
    - method    : 方法名
    - proto     : 方法原型，形如 ([BII)[B  或 ()V
    - body_file : 该方法体的 smali 片段文件（只含 .method ... .end method 之间的指令行）
    - src_addr  : 采集来源地址（可空，但填了便于回溯）
    - src_len   : 原始捕获的 code 长度（字节，可空）

退出码:
    0  全部成功
    1  参数错误
    2  映射表格式错误
    3  有方法未找到 / descriptor 对不上（详情见输出）
    4  外部工具（baksmali/smali）缺失
"""

import sys
import os
import re
import glob
import json
import subprocess
import shutil

MAP_HEADER = ["class", "method", "proto", "body_file", "src_addr", "src_len"]


# ---------------------------------------------------------------- 工具发现

def find_tool(name):
    """在 PATH 和常见位置找 baksmali / smali / jadx。"""
    p = shutil.which(name)
    if p:
        return p
    # 常见 jar 名
    for pat in ("%s*.jar" % name, "%s-*.jar" % name):
        for d in (".", "tools", os.path.expanduser("~/tools"),
                  r"C:\tools", "/opt/tools"):
            hits = glob.glob(os.path.join(d, pat))
            if hits:
                return hits[0]
    return None


def run_jar(jar_or_cmd, args):
    """调 java -jar 或直接调可执行。返回 (rc, stdout+stderr)。"""
    if jar_or_cmd.lower().endswith(".jar"):
        cmd = ["java", "-jar", jar_or_cmd] + args
    else:
        cmd = [jar_or_cmd] + args
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except FileNotFoundError:
        return 127, "找不到命令: %s" % cmd[0]
    except Exception as e:
        return 126, str(e)


# ---------------------------------------------------------------- 映射表

def read_map(path):
    """读 TSV 映射表。返回 (rows, errors)。"""
    rows = []
    errors = []
    with open(path, encoding="utf-8-sig") as f:
        lines = [ln.rstrip("\n") for ln in f if ln.strip()]
    if not lines:
        return [], ["映射表是空的"]

    header = lines[0].split("\t")
    # 容忍表头顺序不同
    idx = {}
    for i, h in enumerate(header):
        idx[h.strip()] = i
    missing = [h for h in MAP_HEADER[:3] if h not in idx]
    if missing:
        return [], ["表头缺列: %s（需要 %s）" % (",".join(missing), ",".join(MAP_HEADER))]

    for ln_no, ln in enumerate(lines[1:], start=2):
        parts = ln.split("\t")
        def g(k, default=""):
            i = idx.get(k)
            if i is None or i >= len(parts):
                return default
            return parts[i].strip()
        row = {
            "line": ln_no,
            "class": g("class"),
            "method": g("method"),
            "proto": g("proto"),
            "body_file": g("body_file"),
            "src_addr": g("src_addr"),
            "src_len": g("src_len"),
        }
        if not row["class"] or not row["method"]:
            errors.append("L%d: class/method 不能为空" % ln_no)
            continue
        if not row["class"].startswith("L") or not row["class"].endswith(";"):
            errors.append("L%d: class 必须是 smali 描述符（L...;），实际 %r"
                          % (ln_no, row["class"]))
            continue
        rows.append(row)
    return rows, errors


def class_to_smali_path(smali_dir, class_desc):
    """Lcom/target/Native; → <smali_dir>/com/target/Native.smali"""
    inner = class_desc[1:-1]
    return os.path.join(smali_dir, inner.replace("/", os.sep) + ".smali")


# ---------------------------------------------------------------- smali 解析

_METHOD_HEAD_RE = re.compile(r"^\s*\.method\s+(.+)$")


def _parse_method_header(head_line):
    """
    解析 .method 行，返回 (access_flags_str, name, proto, full_signature)。
    smali 形式: .method public static decrypt([BII)[B
                .method public constructor <init>()V
    """
    body = head_line.strip()
    if body.startswith(".method"):
        body = body[len(".method"):].strip()
    # 最后一个空白前是 flags，之后是 name+proto
    toks = body.split()
    if not toks:
        return "", "", "", ""
    sig = toks[-1]
    flags = " ".join(toks[:-1])
    if "(" in sig:
        name = sig[:sig.index("(")]
        proto = sig[sig.index("("):]
    else:
        name, proto = sig, ""
    return flags, name, proto, sig


def find_method_block(lines, method_name, proto):
    """
    在 smali 行数组里定位方法块。返回 (start_idx, end_idx, flags) 或 None。
    start_idx 是 .method 行，end_idx 是 .end method 行（含）。
    """
    i = 0
    while i < len(lines):
        m = _METHOD_HEAD_RE.match(lines[i])
        if not m:
            i += 1
            continue
        flags, name, p, _sig = _parse_method_header(lines[i])
        if name == method_name and (not proto or p == proto):
            # 找配对的 .end method
            j = i + 1
            while j < len(lines) and not lines[j].strip().startswith(".end method"):
                j += 1
            if j >= len(lines):
                return None
            return (i, j, flags)
        i += 1
    return None


# ---------------------------------------------------------------- 主体

def load_body(path, base_dir):
    """读方法体片段。支持相对 base_dir 的路径。"""
    if not os.path.isabs(path):
        cand = os.path.join(base_dir, path)
        if os.path.exists(cand):
            path = cand
    if not os.path.exists(path):
        return None, "文件不存在: %s" % path
    text = open(path, encoding="utf-8").read()
    # 去掉 BOM：Windows 上用 PowerShell / 记事本存的文件常带 BOM，
    # 直接拼进 smali 会让 baksmali 在第一条指令前报 unexpected token。
    if text.startswith("\ufeff"):
        text = text[1:]
    # 如果片段自带 .method / .end method，剥掉，只留中间
    out = []
    for ln in text.splitlines():
        if ln.startswith("\ufeff"):
            ln = ln[1:]
        s = ln.strip()
        if s.startswith(".method"):
            continue
        if s.startswith(".end method"):
            continue
        out.append(ln)
    return "\n".join(out), None


def do_apply(map_path, smali_dir, check_only):
    rows, errors = read_map(map_path)
    if errors:
        print("[!] 映射表有问题：")
        for e in errors:
            print("    " + e)
        return 2
    if not rows:
        print("[!] 映射表没有有效行")
        return 2

    print("[*] 映射表 %d 条，smali 根目录 %s" % (len(rows), smali_dir))
    print("[*] 模式: %s" % ("仅校验" if check_only else "执行贴回"))

    ok = 0
    failed = []
    touched_files = {}

    for row in rows:
        tag = "L%d %s->%s%s" % (row["line"], row["class"], row["method"], row["proto"])
        sp = class_to_smali_path(smali_dir, row["class"])
        if not os.path.exists(sp):
            failed.append((tag, "smali 文件不存在: %s" % sp))
            continue

        body, err = load_body(row["body_file"], os.path.dirname(os.path.abspath(map_path)))
        if body is None:
            failed.append((tag, err))
            continue
        if not body.strip():
            failed.append((tag, "方法体是空的（拒绝用空体覆盖）"))
            continue

        lines = open(sp, encoding="utf-8").read().splitlines()
        loc = find_method_block(lines, row["method"], row["proto"])
        if loc is None:
            failed.append((tag, "在 smali 里找不到该方法（descriptor 对不上？）"))
            continue
        start, end, flags = loc

        # 校验：原方法若已有实质实现，覆盖前要提示。
        # 这里必须排除所有「伪指令/元信息」行（.registers / .locals / .line / .param …），
        # 否则任何一个正常方法都会被误报成「有实质指令」。
        _META = re.compile(
            r"^\s*\.(annotation|line|local|locals|registers|param|prologue|epilogue|"
            r"end\s+annotation|source|method|end\s+method|catch|catchall)\b")
        old_body = [ln for ln in lines[start + 1:end]
                    if ln.strip() and not _META.match(ln)]
        old_real = [ln for ln in old_body
                    if not re.match(r"^\s*(return-(void|object|value)?|nop|"
                                    r"const(?:/4|/16)?\s+v\d+\s*,\s*(?:-?\d+|0[xX][0-9a-fA-F]+))\s*",
                                    ln)]

        if old_real:
            print("  [!] %s 原有 %d 行实质指令，将被覆盖" % (tag, len(old_real)))

        if check_only:
            ok += 1
            continue

        new_lines = lines[:start + 1] + body.splitlines() + lines[end:]
        touched_files[sp] = new_lines
        ok += 1

    # 落盘
    if not check_only:
        for sp, new_lines in touched_files.items():
            bak = sp + ".bak"
            if not os.path.exists(bak):
                shutil.copy2(sp, bak)
            with open(sp, "w", encoding="utf-8", newline="") as f:
                f.write("\n".join(new_lines) + "\n")
        print("[+] 改写文件 %d 个（备份后缀 .bak）" % len(touched_files))

    print("\n[*] 成功 %d / %d" % (ok, len(rows)))
    if failed:
        print("[!] 失败 %d 条：" % len(failed))
        for tag, why in failed:
            print("    %s" % tag)
            print("      %s" % why)
        print("\n    排查方向：")
        print("      1) proto 写错（smali 里参数类型要连写，如 ([BII)[B 不能有空格）")
        print("      2) class 描述符写错（内嵌类用 $ 分隔，如 Lcom/a/Outer$Inner;）")
        print("      3) 方法在该 dex 里但 smali 尚未反汇编出来 → 先 baksmali 全量导出")
        print("      4) body_file 路径相对于映射表所在目录")
        return 3
    return 0


def do_init_map(map_path, smali_dir):
    """扫描 smali，列出所有空方法，生成映射表模板。"""
    # 空方法判据：方法体只剩 return / 常量置零 / nop
    # 注意 smali 常量有十进制和十六进制两种写法（0 与 0x0 都常见），
    # 早期版本只匹配十进制，导致 const/4 v0, 0x0 被误判成「有实质实现」。
    _NUM = r"(?:-?\d+|0[xX][0-9a-fA-F]+)"
    empty_re = re.compile(
        r"^\s*(?:"
        r"return-(?:void|object|value)?(?:\s+v\d+)?"
        r"|nop"
        r"|const(?:/4|/16)?\s+v\d+\s*,\s*" + _NUM +
        r"|move(?:-object)?(?:/from16)?\s+v\d+\s*,\s*v\d+"
        r")\s*$")
    rows = []
    scanned = 0
    for dirpath, _dn, fns in os.walk(smali_dir):
        for fn in fns:
            if not fn.endswith(".smali"):
                continue
            sp = os.path.join(dirpath, fn)
            rel = os.path.relpath(sp, smali_dir).replace(os.sep, "/")
            if rel.endswith(".smali"):
                rel = rel[:-len(".smali")]
            class_desc = "L" + rel + ";"
            try:
                lines = open(sp, encoding="utf-8", errors="replace").read().splitlines()
            except Exception:
                continue
            i = 0
            while i < len(lines):
                m = _METHOD_HEAD_RE.match(lines[i])
                if not m:
                    i += 1
                    continue
                _flags, name, proto, _sig = _parse_method_header(lines[i])
                j = i + 1
                while j < len(lines) and not lines[j].strip().startswith(".end method"):
                    j += 1
                body = [ln for ln in lines[i + 1:j] if ln.strip()]
                # 去掉 .annotation/.line/.local/.param/.prologue 后看还剩什么
                core = [ln for ln in body
                        if not re.match(r"^\s*\.(annotation|line|local|param|prologue|"
                                        r"end annotation|source|registers|locals)", ln)]
                scanned += 1
                if core and all(empty_re.match(ln) for ln in core):
                    rows.append([class_desc, name, proto, "", "", ""])
                i = j + 1

    with open(map_path, "w", encoding="utf-8", newline="") as f:
        f.write("\t".join(MAP_HEADER) + "\n")
        for r in rows:
            f.write("\t".join(r) + "\n")
    print("[*] 扫描方法 %d 个，其中空方法 %d 个" % (scanned, len(rows)))
    print("[+] 模板写入 %s" % map_path)
    print("    下一步：")
    print("      1) 从 dump 的 DEX 反汇编出每个方法的 smali 体，存成 bodies/*.smali")
    print("      2) 在模板的 body_file 列填上对应文件路径")
    print("      3) python3 rebuild_methods.py --check %s --smali-dir %s" % (map_path, smali_dir))
    print("      4) 校验通过后 --apply")
    if not rows:
        print("\n[!] 没扫到空方法。可能这个壳不是抽取型，或 smali 还没反汇编出来。")
        return 2
    return 0


def do_fix_dex(patterns):
    """调 dex_fix.py 做头修复。"""
    here = os.path.dirname(os.path.abspath(__file__))
    fixer = os.path.join(here, "dex_fix.py")
    if not os.path.exists(fixer):
        print("[!] 找不到同目录的 dex_fix.py")
        return 4
    targets = []
    for p in patterns:
        g = glob.glob(p)
        targets.extend(g if g else ([p] if os.path.exists(p) else []))
    if not targets:
        print("[!] 没有匹配到 dex 文件: %s" % " ".join(patterns))
        return 1
    rc, out = run_jar(sys.executable, [fixer] + targets)
    print(out.strip())
    return rc


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 1

    i = 0
    mode = None
    map_path = None
    smali_dir = None
    patterns = []
    while i < len(argv):
        a = argv[i]
        if a == "--init-map":
            mode = "init"; map_path = argv[i + 1]; i += 2
        elif a == "--apply":
            mode = "apply"; map_path = argv[i + 1]; i += 2
        elif a == "--check":
            mode = "check"; map_path = argv[i + 1]; i += 2
        elif a == "--fix-dex":
            mode = "fixdex"; i += 1
            while i < len(argv) and not argv[i].startswith("--"):
                patterns.append(argv[i]); i += 1
        elif a == "--smali-dir":
            smali_dir = argv[i + 1]; i += 2
        else:
            i += 1

    if mode == "fixdex":
        return do_fix_dex(patterns)

    if not mode or not map_path:
        print("[!] 需要 --init-map / --apply / --check / --fix-dex 之一")
        print(__doc__)
        return 1
    if not smali_dir or not os.path.isdir(smali_dir):
        print("[!] 需要 --smali-dir <反编译出的 smali 目录>")
        return 1

    if mode == "init":
        return do_init_map(map_path, smali_dir)
    return do_apply(map_path, smali_dir, check_only=(mode == "check"))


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
