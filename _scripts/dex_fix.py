#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DEX 头修复与结构自检

用法:
    python3 dex_fix.py --check dump/*.dex     # 只检查
    python3 dex_fix.py dump/*.dex             # 就地修 checksum / signature

修的是:
    header 0x08  checksum  = adler32(bytes[12:])
    header 0x0C  signature = sha1(bytes[32:])

不修的是（需要重建，不在本脚本职责内）:
    map_list / method_ids / code_off 错位  → 用 smali/dexlib2 重新组装

判据:
    修复后 `--check` 全绿 = 头部自洽；再用 baksmali 全量反汇编确认结构可用。
"""
import sys, zlib, hashlib, struct

SUPPORTED = (b"dex\n035\x00", b"dex\n036\x00", b"dex\n037\x00", b"dex\n038\x00", b"dex\n039\x00")


def check(buf):
    errs = []
    if len(buf) < 0x70:
        return ["文件头不足 0x70 字节"]
    if buf[:8] not in SUPPORTED:
        errs.append("magic 异常: %r" % buf[:8])
    file_size, header_size, endian = struct.unpack_from("<III", buf, 0x20)
    if file_size != len(buf):
        errs.append("file_size=%d 实际=%d (差 %+d)" % (file_size, len(buf), len(buf) - file_size))
    if header_size != 0x70:
        errs.append("header_size=0x%x" % header_size)
    if endian != 0x12345678 and buf[:3] != b"dex":
        errs.append("endian=0x%08x" % endian)
    cksum = struct.unpack_from("<I", buf, 0x08)[0]
    sig = buf[0x0C:0x1C]
    calc_c = zlib.adler32(buf[12:]) & 0xFFFFFFFF
    calc_s = hashlib.sha1(buf[32:]).digest()
    if cksum != calc_c:
        errs.append("checksum 0x%08x != 0x%08x" % (cksum, calc_c))
    if sig != calc_s:
        errs.append("signature 不匹配")
    return errs


def fix(buf):
    buf = bytearray(buf)
    buf[0x08:0x0C] = struct.pack("<I", zlib.adler32(bytes(buf[12:])) & 0xFFFFFFFF)
    buf[0x0C:0x1C] = hashlib.sha1(bytes(buf[32:])).digest()
    return bytes(buf)


def main(argv):
    only_check = "--check" in argv
    files = [a for a in argv if not a.startswith("--")]
    if not files:
        print(__doc__)
        return 1
    bad = 0
    for p in files:
        try:
            raw = open(p, "rb").read()
        except Exception as e:
            print("[!] 读失败 %s: %s" % (p, e)); bad += 1; continue
        errs = check(raw)
        if not errs:
            print("[=] %s OK" % p); continue
        bad += 1
        print("[!] %s" % p)
        for e in errs:
            print("     - " + e)
        if not only_check:
            open(p, "wb").write(fix(raw))
            after = check(open(p, "rb").read())
            print("     [+] 已修复 -> %s" % ("OK" if not after else "仍有问题: %s" % after))
    return 0 if bad == 0 or not only_check else 1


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
