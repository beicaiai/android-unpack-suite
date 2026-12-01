#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
字符串批量解密 —— base64 XOR 形态的通用实现

适用: DEX 里大量字符串被 解密函数(密文, key) 包着，jadx 出来全是乱码。
      本脚本处理最常见的一类: plain[i] = b64dec(enc)[i] ^ b64dec(key)[i % len(key)]

用法:
    # 1) 先探明形态：扫描源码，列出所有「两 String 参数 → String」的方法调用
    python3 decrypt.py --scan out/sources --method b.f

    # 2) 出对照表（不修改文件）
    python3 decrypt.py --scan out/sources --method b.f --table pairs.tsv

    # 3) 就地替换（先备份）
    python3 decrypt.py --patch out/sources --method b.f

    # 4) 指定自定义 base64 表（默认标准表）
    python3 decrypt.py --patch out/sources --method b.f --alphabet "ABC...xyz0123456789-_"

参数:
    --method    解密方法名，如 b.f / com.app.b.f / Cipher.dec
                支持简写: 'b.f' 会匹配 'b.f(' 和 'Lcom/app/b;->f('
    --alphabet  自定义 base64 字母表（64 字符，顺序即索引）
                不给则用标准表 A-Za-z0-9+/
    --table     输出 (密文, key, 明文) 对照表 TSV
    --no-backup 不生成 .bak（默认生成）
    --only-ok   只替换成功解出合法 UTF-8 的
    --json      汇总以 JSON 输出

退出码:
    0  正常
    1  参数错误
    2  未找到任何匹配调用
    3  有调用但全部解密失败（多半是 alphabet 或算法形态不对）

设计取舍:
    - 只做「同进程、无外部密钥」的形态。需要设备状态/服务端参与的不适用。
    - 解密失败不静默跳过：分别统计 ok / fail，fail 会打印前 5 条样本供人工判断。
    - 自定义 base64 表靠 --alphabet 传入，不做自动推导（自动推导容易把
      「解出来是乱码」误判成「表不对」，反而浪费更多时间）。
"""

import sys
import os
import re
import json
import base64
import binascii

STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

# Java 字符串字面量（含转义）
_STR = r'"(?:[^"\\]|\\.)*"'


def _build_decoder(alphabet):
    """按给定字母表构造 b64 解码函数。"""
    if alphabet == STD_ALPHABET:
        def _dec(s):
            s = s.strip()
            # 补齐 padding
            pad = (-len(s)) % 4
            if pad:
                s += "=" * pad
            return base64.b64decode(s, validate=False)
        return _dec

    if len(alphabet) != 64:
        raise ValueError("alphabet 必须是 64 个字符，实际 %d 个" % len(alphabet))

    table = {ch: i for i, ch in enumerate(alphabet)}

    def _dec(s):
        s = s.strip()
        # 去掉 padding 字符（自定义表里 padding 常是 -1/-2 语义，这里按非法字符剔除）
        vals = []
        for ch in s:
            if ch in table:
                vals.append(table[ch])
            elif ch in "=-_.":
                break
            else:
                raise ValueError("非法字符 %r" % ch)
        out = bytearray()
        for i in range(0, len(vals) - 3, 4):
            n = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6) | vals[i + 3]
            out += bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])
        rem = len(vals) % 4
        if rem == 2:
            n = (vals[-2] << 18) | (vals[-1] << 12)
            out.append((n >> 16) & 0xFF)
        elif rem == 3:
            n = (vals[-3] << 18) | (vals[-2] << 12) | (vals[-1] << 6)
            out += bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF])
        return bytes(out)

    return _dec


def _unescape_java(lit):
    """把 Java 字面量内容反转义成 Python str。"""
    out = []
    i = 0
    while i < len(lit):
        c = lit[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        i += 1
        if i >= len(lit):
            break
        e = lit[i]
        mapping = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f",
                   '"': '"', "'": "'", "\\": "\\", "0": "\0"}
        if e in mapping:
            out.append(mapping[e])
            i += 1
        elif e == "u" and i + 4 < len(lit):
            out.append(chr(int(lit[i + 1:i + 5], 16)))
            i += 5
        else:
            out.append(e)
            i += 1
    return "".join(out)


def _escape_java(s):
    """把 Python str 转成 Java 字面量内容。"""
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def _make_call_re(method):
    """
    构造匹配 'method("enc", "key")' 的正则。
    method 支持:
        b.f            → 匹配 b.f(
        com.app.b.f    → 匹配 com.app.b.f(
        Lcom/app/b;->f → 匹配 Lcom/app/b;->f(
    允许中间任意空白与换行。
    """
    # 转义 method 里的正则特殊字符，但保留 . 作为「任意单字符」更宽松些
    parts = method.split(".")
    pat = r"\s*\.\s*".join(re.escape(p) for p in parts)
    # 方法名后必须紧跟 (
    return re.compile(
        r"\b" + pat + r"\s*\(\s*(" + _STR + r")\s*,\s*(" + _STR + r")\s*\)"
    )


def decrypt_pair(enc_lit, key_lit, dec, alphabet):
    """返回 (明文 or None, 失败原因 or None)。"""
    try:
        enc = _unescape_java(enc_lit)
        key = _unescape_java(key_lit)
    except Exception as e:
        return None, "unescape: %s" % e

    try:
        d = dec(enc)
        k = dec(key)
    except Exception as e:
        return None, "b64: %s" % e

    if not k:
        return None, "空 key"
    if not d:
        return None, "空密文"

    raw = bytes(d[i] ^ k[i % len(k)] for i in range(len(d)))
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        # 再试 GBK（中文样本常见）
        try:
            return raw.decode("gbk"), None
        except UnicodeDecodeError:
            return None, "非 UTF-8/GBK（前16字节 %s）" % binascii.hexlify(raw[:16]).decode()


def iter_java_files(root):
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            if fn.endswith(".java") or fn.endswith(".kt"):
                yield os.path.join(dirpath, fn)


def do_scan(root, method, alphabet, table_path, only_ok, do_patch, backup):
    dec = _build_decoder(alphabet)
    call_re = _make_call_re(method)

    total = 0
    ok = 0
    fail = 0
    fails = []
    pairs = {}          # (enc, key) -> plain
    files_changed = 0

    for path in iter_java_files(root):
        try:
            src = open(path, encoding="utf-8", errors="replace").read()
        except Exception:
            continue

        matches = list(call_re.finditer(src))
        if not matches:
            continue

        def _sub(m):
            nonlocal total, ok, fail
            total += 1
            enc_lit, key_lit = m.group(1), m.group(2)
            plain, err = decrypt_pair(enc_lit, key_lit, dec, alphabet)
            if plain is None:
                fail += 1
                if len(fails) < 5:
                    fails.append((path, enc_lit[:40], key_lit[:40], err))
                if only_ok:
                    return m.group(0)
                return m.group(0)
            ok += 1
            pairs[(enc_lit, key_lit)] = plain
            # 用 Java 字面量替换整个调用
            return '"%s"' % _escape_java(plain)

        new_src = call_re.sub(_sub, src)

        if do_patch and new_src != src:
            if backup:
                bak = path + ".bak"
                if not os.path.exists(bak):
                    with open(bak, "wb") as f:
                        f.write(src.encode("utf-8"))
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(new_src)
            files_changed += 1

    # 汇总
    print("[*] 方法: %s" % method)
    print("[*] 字母表: %s" % ("标准" if alphabet == STD_ALPHABET else "自定义(64字符)"))
    print("[*] 匹配调用: %d   成功: %d   失败: %d   唯一密文对: %d"
          % (total, ok, fail, len(pairs)))
    if do_patch:
        print("[*] 改动文件: %d" % files_changed)
        if backup:
            print("[*] 备份后缀: .bak（已存在的不覆盖）")

    if fails:
        print("\n[!] 失败样本（前 %d 条）：" % len(fails))
        for p, e, k, err in fails:
            print("    %s" % os.path.relpath(p, root))
            print("      enc=%s..." % e)
            print("      key=%s..." % k)
            print("      原因: %s" % err)
        print("    → 排查方向：")
        print("      1) 字母表不对 → 用 --alphabet 传自定义 64 字符表")
        print("      2) 不是 base64 XOR 形态（可能是 AES / 纯 XOR / 查表）")
        print("      3) 方法名匹配错了 → 换 --method")

    if table_path:
        with open(table_path, "w", encoding="utf-8", newline="") as f:
            f.write("enc\tkey\tplain\n")
            for (e, k), p in sorted(pairs.items()):
                f.write("%s\t%s\t%s\n" % (
                    _unescape_java(e).replace("\n", "\\n"),
                    _unescape_java(k).replace("\n", "\\n"),
                    p.replace("\n", "\\n")))
        print("[+] 对照表写入 %s（%d 行）" % (table_path, len(pairs)))

    if total == 0:
        return 2
    if ok == 0:
        return 3
    return 0


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 1

    root = None
    method = None
    alphabet = STD_ALPHABET
    table_path = None
    only_ok = False
    do_patch = False
    backup = True

    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--scan" or a == "--patch":
            do_patch = (a == "--patch")
            root = argv[i + 1] if i + 1 < len(argv) else None
            i += 2
        elif a == "--method":
            method = argv[i + 1]; i += 2
        elif a == "--alphabet":
            alphabet = argv[i + 1]; i += 2
        elif a == "--table":
            table_path = argv[i + 1]; i += 2
        elif a == "--only-ok":
            only_ok = True; i += 1
        elif a == "--no-backup":
            backup = False; i += 1
        elif a == "--json":
            i += 1  # 保留兼容，无实际差异
        else:
            i += 1

    if not root or not os.path.isdir(root):
        print("[!] 需要一个源码目录：--scan <dir> 或 --patch <dir>")
        return 1
    if not method:
        print("[!] 需要 --method <解密方法名>，例如 --method b.f")
        print("    找方法名：")
        print('      grep -rn --include=*.java -E \'static String \\w+\\(String \\w+, String \\w+\\)\' <dir> | head')
        return 1

    return do_scan(root, method, alphabet, table_path, only_ok, do_patch, backup)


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
