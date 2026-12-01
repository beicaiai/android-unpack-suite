#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""自测：造一个带 overlay + dexdata0 + fdex 尾的假 APK，验证 shell_detect / container_triage

用法: python3 selftest.py
产出: %TEMP%\\su_test\\fake.apk，并打印两个脚本的判定结果
"""
import sys, os, struct, zlib, hashlib, zipfile, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


def make_fake_apk(path):
    dex = bytearray(b"dex\n035\x00" + b"\x00" * 0x68)
    # DEX 头：0x68 = data_size，0x6C = data_off
    data_off, data_size = 0x70, 64
    struct.pack_into("<I", dex, 0x68, data_size)
    struct.pack_into("<I", dex, 0x6C, data_off)
    dex += b"\xAA" * data_size                 # data 区（含 map_list 占位）
    dex += b"dexdata0" + b"\xBB" * 200         # overlay 开头标记
    dex += bytes(range(256)) * 8               # 高熵段
    dex += b"fdex"                             # 尾标记
    struct.pack_into("<I", dex, 0x20, len(dex))
    dex[0x08:0x0C] = struct.pack("<I", zlib.adler32(bytes(dex[12:])) & 0xFFFFFFFF)
    dex[0x0C:0x1C] = hashlib.sha1(bytes(dex[32:])).digest()

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("classes.dex", bytes(dex))
        z.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF" + b"\x00" * 200)
        z.writestr("assets/libjiagu_a64.so", b"\x7fELF" + b"\x00" * 200)
    return path


def main():
    d = os.path.join(tempfile.gettempdir(), "su_test")
    os.makedirs(d, exist_ok=True)
    apk = os.path.join(d, "fake.apk")
    make_fake_apk(apk)
    print("[i] 伪造 APK: %s (%d bytes)" % (apk, os.path.getsize(apk)))
    print("[i] 预期: status=known_shell family=qihoo-360-jiagu variant=fdex-overlay "
          "generation=second-generation-candidate\n")

    py = sys.executable
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    for name, script in (("shell_detect", "shell_detect.py"),
                         ("container_triage", "container_triage.py")):
        args = [py, os.path.join(HERE, script), apk, "--json", os.path.join(d, name + ".json")]
        r = subprocess.run(args, capture_output=True, env=env)
        out = (r.stdout or b"").decode("utf-8", "replace")
        err = (r.stderr or b"").decode("utf-8", "replace")
        print("=== %s (rc=%d) ===" % (name, r.returncode))
        print((out.strip() or err.strip()))
        print()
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
    sys.exit(main())
