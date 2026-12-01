#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""白盒 AES 的 DCA（差分计算分析）骨架

原理（Bos et al., CHES 2016）：
  白盒把密钥藏进表，但"访问了表的哪一行"仍然依赖密钥。
  把内存访问地址当作功耗曲线做相关性分析，就能逐字节恢复密钥。

用法:
    # 1) 先用调试器/DBI/模拟器采集 trace，每个明文一个文件，每行是访问过的地址
    #    traces/0.txt, traces/1.txt, ...  与 plaintexts.txt 顺序一一对应
    # 2) 跑分析
    python3 whitebox_dca.py --traces traces/ --plaintexts pts.txt --byte 0
    # 3) 对 byte 0..15 各跑一次

判据:
    正确密钥猜测的相关系数会显著高于其余 255 个（通常 3 倍以上），
    且换一批 trace 仍然稳定居首。

局限（照实说）:
    - 这是骨架，trace 采集必须你自己按目标环境实现
    - 内部编码/掩码较强的实现需要二阶 DCA，本脚本只做一阶
    - 样本量不足时噪声会把正确答案盖住，先加样本再加猜测
"""
import os
import sys
import glob
import argparse
import math
from collections import Counter

# AES S-box
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)


def hamming_weight(x):
    return bin(x & 0xFF).count("1")


def pearson(a, b):
    n = len(a)
    if n == 0:
        return 0.0
    ma = sum(a) / n
    mb = sum(b) / n
    num = sum((x - ma) * (y - mb) for x, y in zip(a, b))
    da = math.sqrt(sum((x - ma) ** 2 for x in a))
    db = math.sqrt(sum((y - mb) ** 2 for y in b))
    if da == 0 or db == 0:
        return 0.0
    return num / (da * db)


def load_traces(dirpath):
    files = sorted(glob.glob(os.path.join(dirpath, "*.txt")),
                   key=lambda p: int(os.path.splitext(os.path.basename(p))[0]))
    traces = []
    for f in files:
        addrs = []
        with open(f, "r", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    addrs.append(int(line, 0))
                except ValueError:
                    continue
        traces.append(addrs)
    return traces


def build_matrix(traces):
    """把不等长的地址序列压成「地址 → 计数」向量，取所有 trace 出现过的地址并集"""
    counters = [Counter(t) for t in traces]
    universe = set()
    for c in counters:
        universe.update(c.keys())
    universe = sorted(universe)
    idx = {a: i for i, a in enumerate(universe)}
    matrix = []
    for c in counters:
        row = [0] * len(universe)
        for a, n in c.items():
            row[idx[a]] = n
        matrix.append(row)
    return universe, matrix


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--traces", required=True, help="trace 目录（0.txt,1.txt,... 与明文顺序一致）")
    ap.add_argument("--plaintexts", required=True, help="每行一个明文字节（hex 或 dec），对应 byte 位置")
    ap.add_argument("--byte", type=int, default=0, help="分析第几个明文/密钥字节（0..15）")
    ap.add_argument("--top", type=int, default=5, help="显示前 N 个候选")
    a = ap.parse_args(argv)

    pts_raw = [l.strip() for l in open(a.plaintexts) if l.strip()]
    pts = []
    for l in pts_raw:
        v = int(l, 16) if l.lower().startswith("0x") else (
            int(l, 16) if any(c in "abcdefABCDEF" for c in l) else int(l))
        pts.append(v & 0xFF)

    traces = load_traces(a.traces)
    if len(traces) != len(pts):
        print(f"[!] trace 数({len(traces)}) != 明文数({len(pts)})，请对齐"); return 2
    if len(traces) < 500:
        print(f"[!] 样本只有 {len(traces)} 条，一阶 DCA 通常需 500+（理想几千），结果噪声会很大")

    print(f"[*] 加载 {len(traces)} 条 trace，分析 byte {a.byte}")
    universe, matrix = build_matrix(traces)
    print(f"[*] 地址并集 {len(universe)} 个")

    results = []
    for k in range(256):
        hyp = [hamming_weight(SBOX[(p ^ k) & 0xFF]) for p in pts]
        best_corr = 0.0
        best_addr = None
        for j in range(len(universe)):
            col = [row[j] for row in matrix]
            c = abs(pearson(hyp, col))
            if c > best_corr:
                best_corr, best_addr = c, universe[j]
        results.append((best_corr, k, best_addr))

    results.sort(reverse=True)
    print("\n[+] Top 候选（相关系数 / 密钥猜测 / 触发地址）:")
    for c, k, addr in results[:a.top]:
        print(f"    0x{k:02x}  corr={c:.4f}  addr=0x{addr:x}")

    top, second = results[0], results[1] if len(results) > 1 else (0.0, 0, None)
    print()
    if top[0] > 0.15 and (second[0] == 0 or top[0] / max(second[0], 1e-9) > 1.5):
        print(f"[OK] 高置信度候选: 密钥字节猜测 0x{top[1]:02x} (corr={top[0]:.4f}, addr=0x{top[2]:x})")
    else:
        print("[?] 区分度不足：加样本 / 换中间值假设 / 考虑二阶 DCA（内部编码较强时）")
    print("\n提醒：换一批独立 trace 复核仍居首，才可认定该字节。")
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
