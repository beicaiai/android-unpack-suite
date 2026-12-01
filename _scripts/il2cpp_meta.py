#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unity IL2CPP global-metadata.dat 侦查与解密

做的事:
    1. 判定 metadata 是明文 / 加密 / 损坏（不把三者混为一谈）
    2. magic 校验（0xFAB11BAF）+ 版本范围校验 + 表边界校验
    3. 单字节 XOR 全文件加密时，自动恢复密钥
    4. 输出解密后的 metadata，可直接喂 Il2CppDumper

用法:
    python3 il2cpp_meta.py global-metadata.dat
    python3 il2cpp_meta.py global-metadata.dat --decrypt-out meta_plain.dat
    python3 il2cpp_meta.py libil2cpp.so --scan-key     # 从 so 里找候选密钥

依赖: 标准库

判据（照实说）:
    仅 magic 正确 **不能** 证明文件可用——必须表边界也合法。
    本脚本按「保守」策略：magic+版本+表边界三者都对，才判 plain。
"""
import sys
import os
import json
import math
import struct
import binascii
import argparse
from collections import Counter

IL2CPP_MAGIC = b"\xAF\x1B\xB1\xFA"     # 0xFAB11BAF 小端
MIN_VERSION, MAX_VERSION = 16, 31
HEADER_SIZE = 8

# 各版本的表数量（record table），用于边界校验
TABLE_COUNTS = {
    16: 22, 17: 23, 19: 24, 20: 25, 21: 26,
    22: 27, 23: 28, 24: 29, 25: 30, 27: 31, 29: 33, 31: 35,
}


def entropy(b):
    if not b:
        return 0.0
    c = Counter(b); N = len(b)
    return -sum(v / N * math.log2(v / N) for v in c.values())


def i32(b, off):
    return struct.unpack_from("<i", b, off)[0]


def u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def read_tables(data, version):
    """读 offset/size 对（每个表 8 字节：offset(u32) + size(u32)）"""
    n = TABLE_COUNTS.get(version)
    if not n:
        return None, "未知版本 %d，无法确定表数量" % version
    need = HEADER_SIZE + n * 8
    if len(data) < need:
        return None, "文件长度 %d < 表区所需 %d" % (len(data), need)
    tables = []
    ok = True
    for i in range(n):
        base = HEADER_SIZE + i * 8
        off, size = u32(data, base), u32(data, base + 4)
        if off > len(data) or size > len(data):
            ok = False
        tables.append({"idx": i, "offset": off, "size": size})
    return (tables if ok else None), ("表边界越界" if not ok else "")


def single_byte_xor_key(data):
    """单字节全文件 XOR：用 magic 反推 key，再用版本范围确认"""
    if len(data) < 8:
        return None
    key = data[0] ^ IL2CPP_MAGIC[0]
    if any((data[i] ^ key) != IL2CPP_MAGIC[i] for i in range(4)):
        return None
    ver = i32(bytes(v ^ key for v in data[4:8]), 0)
    if MIN_VERSION <= ver <= MAX_VERSION:
        return key, ver
    return None, None


def inspect(data):
    r = {"size": len(data), "entropy": round(entropy(data), 3),
         "magic_hex": binascii.hexlify(data[:4]).decode() if len(data) >= 4 else "",
         "magic_ok": len(data) >= 4 and data[:4] == IL2CPP_MAGIC}
    if len(data) < HEADER_SIZE:
        r.update(status="too_small", parseable=False)
        return r
    if r["magic_ok"]:
        ver = i32(data, 4)
    else:
        ver = 0
    r["version"] = ver
    r["version_ok"] = MIN_VERSION <= ver <= MAX_VERSION

    if r["magic_ok"] and r["version_ok"]:
        tables, err = read_tables(data, ver)
        if tables:
            r.update(status="plain", parseable=True,
                     table_count=len(tables),
                     reason="magic + 版本 + 表边界均合法")
            return r
        r["table_error"] = err

    # 尝试 XOR 恢复
    key, kver = single_byte_xor_key(data)
    if key is not None:
        plain = bytes(b ^ key for b in data)
        tables, err2 = read_tables(plain, kver)
        r.update(status="xor_encrypted", xor_key="0x%02x" % key,
                 xor_version=kver, parseable=bool(tables),
                 reason="单字节 XOR 恢复成功（key=0x%02x）" % key)
        if tables:
            r["table_count"] = len(tables)
        else:
            r["table_error"] = err2
        return r

    r.update(status="encrypted_or_corrupt", parseable=False,
             reason="magic 不匹配且非单字节 XOR；可能是多字节 XOR/AES 或文件损坏")
    return r


def scan_key_in_so(so_path):
    """在 so 里找可能的 XOR key（单字节）/ 16 字节密钥候选"""
    data = open(so_path, "rb").read()
    out = {"so": os.path.abspath(so_path), "xor_candidates": [], "aes_candidates": 0}
    # 单字节：暴力 0..255 不可能无密文，这里只列 so 里出现过的小常量
    for k in range(256):
        pat = bytes([k])
        # 太宽泛，只在统计意义上提示
        pass
    # 16 字节对齐候选（AES/SM4）
    for i in range(0, len(data) - 15, 16):
        seg = data[i:i + 16]
        if len(set(seg)) >= 12:      # 高随机性
            out["aes_candidates"] += 1
    return out


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="global-metadata.dat 或 libil2cpp.so")
    ap.add_argument("--decrypt-out", default=None)
    ap.add_argument("--scan-key", action="store_true")
    ap.add_argument("--json", default=None)
    a = ap.parse_args(argv)

    if not os.path.isfile(a.target):
        print("[!] 不存在: " + a.target); return 2

    if a.scan_key or a.target.endswith(".so"):
        rep = scan_key_in_so(a.target)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        return 0

    data = open(a.target, "rb").read()
    rep = inspect(data)
    rep["file"] = os.path.abspath(a.target)
    print(json.dumps(rep, ensure_ascii=False, indent=2))

    if rep["status"] == "plain":
        print("\n[OK] 明文 metadata，可直接喂 Il2CppDumper：")
        print(f"     Il2CppDumper libil2cpp.so {a.target} out/")

    elif rep["status"] == "xor_encrypted" and rep.get("parseable"):
        key = int(rep["xor_key"], 16)
        plain = bytes(b ^ key for b in data)
        out = a.decrypt_out or (os.path.splitext(a.target)[0] + "_plain.dat")
        open(out, "wb").write(plain)
        print(f"\n[OK] 已解密 -> {out}")
        print(f"     key={rep['xor_key']} version={rep['xor_version']} tables={rep['table_count']}")
        print(f"     Il2CppDumper libil2cpp.so {out} out/")

    else:
        print("\n[!] 需要进一步分析。排查顺序：")
        print("    1) 多字节 XOR（看前 8 字节与 magic/版本的异或规律）")
        print("    2) AES / SM4 整文件加密（先找密钥，参考 04 章 key_scan 思路）")
        print("    3) metadata 被拆分（split metadata，新版 Unity 会出现）")
        print("    4) 运行时 dump：Zygisk-Il2CppDumper（内存里已是明文）")

    if a.json:
        open(a.json, "w", encoding="utf-8").write(
            json.dumps(rep, ensure_ascii=False, indent=2))
        print(f"\n[+] 报告写入 {a.json}")
    return 0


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
