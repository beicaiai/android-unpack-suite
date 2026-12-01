#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""合成 trace 自测 DCA：造一个"正确密钥 = 0x5A"的假白盒，验证脚本能恢复它

用法: python3 dca_selftest.py
产出: %TEMP%\\wb_test\\ 下的 traces/ 与 pts.txt，然后跑 whitebox_dca.py
"""
import os
import sys
import random
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
TRUE_KEY = 0x5A
N = 3000


def main():
    d = os.path.join(tempfile.gettempdir(), "wb_test")
    tr = os.path.join(d, "traces")
    os.makedirs(tr, exist_ok=True)
    random.seed(1234)

    pts = []
    for i in range(N):
        p = random.randrange(256)
        pts.append(p)
        hw = bin(SBOX[p ^ TRUE_KEY]).count("1")
        # 模拟"表索引依赖中间值"：中间值的汉明重量决定访问哪个地址族
        base = 0x1000 + hw * 0x100
        addrs = [base + random.randrange(16) for _ in range(6)]
        # 加噪：三条无关访问
        addrs += [0x9000 + random.randrange(64) for _ in range(3)]
        with open(os.path.join(tr, "%d.txt" % i), "w") as f:
            for a in addrs:
                f.write("0x%x\n" % a)

    pt_file = os.path.join(d, "pts.txt")
    with open(pt_file, "w") as f:
        for p in pts:
            f.write("%d\n" % p)

    print("[i] 合成 %d 条 trace，真实密钥字节 = 0x%02x" % (N, TRUE_KEY))
    print("[i] trace 目录: %s\n" % tr)

    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([sys.executable, os.path.join(HERE, "whitebox_dca.py"),
                        "--traces", tr, "--plaintexts", pt_file, "--byte", "0", "--top", "3"],
                       capture_output=True, env=env)
    out = (r.stdout or b"").decode("utf-8", "replace")
    # 控制台可能是 GBK，替换不可编码字符以保打印不崩
    sys.stdout.write(out.encode(sys.stdout.encoding or "utf-8", "replace").decode(
        sys.stdout.encoding or "utf-8", "replace"))
    if r.returncode != 0:
        err = (r.stderr or b"").decode("utf-8", "replace")
        sys.stdout.write(err.encode(sys.stdout.encoding or "utf-8", "replace").decode(
            sys.stdout.encoding or "utf-8", "replace"))
    return r.returncode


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
