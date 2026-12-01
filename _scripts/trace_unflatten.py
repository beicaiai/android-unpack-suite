#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OLLVM 平坦化函数执行路径采样（辅助砍恒假分支 / 垃圾块）

用法:
    python3 trace_unflatten.py libtarget.so 0x12340 [--arch arm64|arm] [--steps 200000] [--base 0x0]

产出:
    控制台：命中地址与次数
    trace_blocks.txt：一行一个 RVA，可直接给 IDAPython 做标记/删块

依赖:
    pip install unicorn capstone

局限（照实说）:
    只适用于能独立执行的纯计算函数。带 JNIEnv / 系统调用依赖的函数需要自己补 stub，
    否则会在第一个外部依赖处停下——此时把已跑到的部分当证据即可。
"""
import sys, argparse, collections

try:
    from unicorn import Uc, UC_ARCH_ARM64, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UcError
except ImportError:
    print("需要 unicorn: pip install unicorn capstone")
    sys.exit(2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("so")
    ap.add_argument("entry", help="函数入口 RVA，例如 0x12340")
    ap.add_argument("--arch", default="arm64", choices=["arm64", "arm"])
    ap.add_argument("--steps", type=int, default=200000)
    ap.add_argument("--base", default="0x0", help="映射基址，默认 0 与 so vaddr 对齐")
    ap.add_argument("--out", default="trace_blocks.txt")
    a = ap.parse_args()

    data = open(a.so, "rb").read()
    if data[:4] != b"\x7fELF":
        raise SystemExit("不是 ELF: " + a.so)

    base = int(a.base, 16)
    size = (len(data) + 0xFFFF) & ~0xFFFF

    if a.arch == "arm64":
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        SP = 0x1F  # ARM64 SP reg id 用常量名更稳，这里用字符串回退
        from unicorn.arm64_const import UC_ARM64_REG_SP as SP
    else:
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        from unicorn.arm_const import UC_ARM_REG_SP as SP

    uc.mem_map(base, size)
    uc.mem_write(base, data)

    stack = 0x10000000
    uc.mem_map(stack, 0x20000)
    uc.reg_write(SP, stack + 0x10000)

    hits = collections.OrderedDict()
    stop = {"n": 0}

    def on_code(uc_, address, size_, _u):
        hits[address] = hits.get(address, 0) + 1
        stop["n"] += 1
        if stop["n"] >= a.steps:
            uc_.emu_stop()

    uc.hook_add(UC_HOOK_CODE, on_code)

    entry = int(a.entry, 16) + base
    print("[*] arch=%s entry=0x%x steps=%d" % (a.arch, entry, a.steps))
    try:
        uc.emu_start(entry, 0, count=a.steps)
    except UcError as e:
        print("[!] 停止: %s（已跑部分仍有效）" % e)

    print("[+] 指令数=%d 唯一地址=%d" % (stop["n"], len(hits)))
    with open(a.out, "w") as f:
        for addr in hits:
            f.write("0x%x\n" % (addr - base))
    print("[+] 写入 %s（RVA，可直接喂 IDAPython）" % a.out)
    print("[提示] 未出现在该文件里的基本块 = 实际未执行，可作为恒假分支候选")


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
    main()
