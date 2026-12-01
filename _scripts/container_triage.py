#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""容器段侦查：overlay 定位 / 段边界 / 熵剖面 / fdex 候选

用法:
    python3 container_triage.py target.apk [--dex classes.dex] [--json out.json]

输出:
    每个 dex 的 valid_data_end、overlay 起止、按 1KB 切片的熵剖面（定位加密段边界）、
    fdex 候选位置、段长候选（依据熵跳变），用于后续解密与段核对。

说明:
    fdex 出现次数只是【候选】，真实段数必须用解密后的 DEX 长度与容器边界核对。
"""
import sys, os, json, math, struct, zipfile
from collections import Counter


def ent(b):
    if not b:
        return 0.0
    c = Counter(b); N = len(b)
    return -sum(v / N * math.log2(v / N) for v in c.values())


def profile(buf, win=1024):
    """按窗口返回 (offset, entropy)，用于找熵跳变点（= 段边界候选）"""
    out = []
    for i in range(0, len(buf), win):
        out.append((i, round(ent(buf[i:i + win]), 2)))
    return out


def analyze_dex(name, b):
    r = {"name": name, "size": len(b), "entropy": round(ent(b), 2)}
    if len(b) < 0x70 or b[:4] != b"dex\n":
        r["note"] = "非标准 dex 头（可能已加密或截断）"
        return r
    file_size = struct.unpack_from("<I", b, 0x20)[0]
    # DEX 头布局：0x68 = data_size，0x6C = data_off（注意顺序，别写反）
    data_size = struct.unpack_from("<I", b, 0x68)[0]
    data_off = struct.unpack_from("<I", b, 0x6C)[0]
    ve = data_off + data_size
    overlay = b[ve:]
    r.update({
        "declared_size": file_size,
        "size_consistent": file_size == len(b),
        "valid_data_end": "0x%x" % ve,
        "overlay_off": "0x%x" % ve,
        "overlay_len": len(overlay),
        "overlay_entropy": round(ent(overlay), 2) if overlay else 0.0,
        "dexdata0_nearby": b"dexdata0" in b[ve:ve + 4096],
        "fdex_offsets": [hex(i) for i in range(len(b)) if b.startswith(b"fdex", i)][:32],
        "eof_fdex": b.rstrip().endswith(b"fdex"),
    })
    if overlay:
        prof = profile(overlay)
        # 熵跳变：相邻窗口差 > 0.8 视为边界候选
        bounds = []
        for i in range(1, len(prof)):
            if abs(prof[i][1] - prof[i - 1][1]) > 0.8:
                bounds.append({"offset": "overlay+0x%x" % prof[i][0], "entropy": prof[i][1]})
        r["entropy_profile_sample"] = prof[:16]
        r["boundary_candidates"] = bounds[:16]
    return r


def main(argv):
    if not argv:
        print(__doc__); return 1
    apk = argv[0]
    rep = {"apk": os.path.abspath(apk), "dex": []}

    if "--dex" in argv:
        p = argv[argv.index("--dex") + 1]
        rep["dex"].append(analyze_dex(os.path.basename(p), open(p, "rb").read()))
    else:
        if not os.path.isfile(apk):
            print("[!] 不存在: " + apk); return 2
        z = zipfile.ZipFile(apk)
        for n in z.namelist():
            if n.endswith(".dex"):
                rep["dex"].append(analyze_dex(n, z.read(n)))

    out = json.dumps(rep, ensure_ascii=False, indent=2)
    if "--json" in argv:
        dst = argv[argv.index("--json") + 1]
        open(dst, "w", encoding="utf-8").write(out)
        print("[+] 写入 " + dst)
        for d in rep["dex"]:
            print("  %s: overlay=%s entropy=%s fdex=%d eof_fdex=%s"
                  % (d["name"], d.get("overlay_len"), d.get("overlay_entropy"),
                     len(d.get("fdex_offsets", [])), d.get("eof_fdex")))
    else:
        print(out)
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
