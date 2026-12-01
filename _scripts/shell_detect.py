#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""APK / DEX 加壳侦测：结构 + 熵 + 厂商特征 + 容器布局

用法:
    python3 shell_detect.py target.apk [--json out.json]

输出: 结构化报告（家族 / 变体 / 代际候选 / 路线建议），人工复核用。
说明: 这是启发式判定，不是结论。任一单点信号都不足以定罪，必须交叉。
"""
import sys, os, json, math, struct, zipfile, hashlib
from collections import Counter

MAGIC = b"dex\n035\x00"
SUPPORTED_DEX = (b"dex\n035\x00", b"dex\n036\x00", b"dex\n037\x00", b"dex\n038\x00", b"dex\n039\x00")

# 厂商特征：路径片段 / so 名 / stub 类名
SIGS = {
    "qihoo-360-jiagu":  {"lib": ["libjiagu.so", "libjiagu_art.so", "libjiagu_a64.so", "libjiagu_x86.so"],
                         "path": ["assets/libjiagu"], "cls": ["com.stub.StubApp", "com.qihoo.util"]},
    "tencent-legu":     {"lib": ["libshella.so", "libshellx.so", "libshell-super"], "path": [],
                         "cls": ["com.tencent.StubShell.TxAppEntry"]},
    "tencent-legu-yu":  {"lib": ["libtup.so"], "path": [], "cls": ["com.tencent.bugly.legu"]},
    "ijiami":           {"lib": ["libexec.so", "libexecmain.so"], "path": ["ijiami.dat", "assets/ijiami.ajm"],
                         "cls": ["com.shell.SuperApplication", "s.h.e.l.l.S"]},
    "bangcle-secneo":   {"lib": ["libsecexe.so", "libsecmain.so", "libDexHelper.so"], "path": [],
                         "cls": ["com.secneo.apkwrapper.AW", "com.secneo.apkwrapper.ApplicationWrapper"]},
    "baidu-protect":    {"lib": ["libbaiduprotect.so", "libbaiduprotect_x86.so"], "path": [],
                         "cls": ["com.baidu.protect.StubApplication"]},
    "ali-mobisec":      {"lib": ["libmobisec.so", "libfakejni.so"], "path": ["aliprotect.dat"],
                         "cls": ["com.ali.mobisecenhance.StubApplication"]},
    "naga":             {"lib": ["libchaosvmp.so", "libddog.so", "libfdog.so", "libnagaina.so"], "path": [],
                         "cls": ["com.nagain.b"]},
    "netease-yidun":    {"lib": ["libopenDexHelper.so", "libnesec.so"], "path": [],
                         "cls": ["com.netease.nis.wrapper.MyApplication"]},
    "dingxiang":        {"lib": ["libtianshu.so", "libtdx"], "path": [], "cls": ["com.dingxiang"]},
    # ---- 实测补充（真样本验证后加入，通用规则而非厂商名）----
    # 规则 A：自研注入式壳的四件套组合
    #   payload(业务) + injector(注入器) + guard(安全组件) + hook 框架
    #   正常 App 不会同时打包这四类，命中即高度可疑
    "self-injector-shell": {
        "lib": ["injector", "payload", "guard", "lsplant", "dobby"],
        "path": [], "cls": ["HookEngine"],
    },
    # 规则 B：APK 内打包 ART hook 框架 = 注入型工具/壳（强信号）
    "art-hook-framework": {
        "lib": ["liblsplant.so", "libdobby.so", "libsandhook.so",
                "libwhale.so", "libbhook.so", "libshadowhook.so"],
        "path": [], "cls": [],
    },
}


def entropy(b):
    if not b:
        return 0.0
    c = Counter(b); N = len(b)
    return -sum(v / N * math.log2(v / N) for v in c.values())


def main(argv):
    if not argv:
        print(__doc__); return 1
    apk = argv[0]
    if not os.path.isfile(apk):
        print("[!] 不存在: " + apk); return 2

    raw = open(apk, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    z = zipfile.ZipFile(apk)
    names = z.namelist()

    rep = {
        "apk": os.path.abspath(apk),
        "apk_sha256": sha,
        "dex": [], "families": [], "evidence": [],
        "variant": "unknown", "generation": "unknown", "routing": {}
    }

    # ---- 1. DEX 结构 / 熵 / 容器 ----
    for n in names:
        if not n.endswith(".dex"):
            continue
        b = z.read(n)
        d = {"name": n, "size": len(b), "entropy": round(entropy(b), 2), "magic_ok": b[:4] == b"dex\n"}
        if d["magic_ok"] and len(b) >= 0x70:
            file_size = struct.unpack_from("<I", b, 0x20)[0]
            # DEX 头：0x68 = data_size，0x6C = data_off
            data_size = struct.unpack_from("<I", b, 0x68)[0]
            data_off = struct.unpack_from("<I", b, 0x6C)[0]
            ve = data_off + data_size
            overlay = b[ve:]
            d.update({
                "declared_size": file_size,
                "size_consistent": file_size == len(b),
                "valid_data_end": "0x%x" % ve,
                "overlay": len(overlay),
                "overlay_entropy": round(entropy(overlay), 2) if overlay else 0.0,
                "dexdata0_nearby": b"dexdata0" in b[ve:ve + 4096],
                "fdex_count": b.count(b"fdex"),
                "eof_fdex": b.rstrip().endswith(b"fdex"),
            })
        rep["dex"].append(d)

    # ---- 2. 厂商特征 ----
    lower_names = [x.lower() for x in names]
    blob = b""
    for n in names:
        if n.endswith(".dex") or n.startswith("assets/") or "/lib" in n:
            try: blob += z.read(n)[:2 * 1024 * 1024]
            except Exception: pass
    blob_s = blob.lower()

    for fam, sig in SIGS.items():
        hit = []
        for so in sig["lib"]:
            if so.lower().encode() in blob_s: hit.append("lib:" + so)
        for p in sig["path"]:
            if any(p.lower() in x for x in lower_names): hit.append("path:" + p)
        for c in sig["cls"]:
            if c.lower().encode() in blob_s: hit.append("cls:" + c)
        if hit:
            rep["families"].append({"family": fam, "markers": hit, "score": len(hit)})
            rep["evidence"] += hit

    rep["families"].sort(key=lambda x: -x["score"])

    # ---- 3. 变体 / 代际判定 ----
    fdex_strong = any(d.get("dexdata0_nearby") or d.get("eof_fdex") for d in rep["dex"])
    fdex_any = any(d.get("fdex_count", 0) > 0 for d in rep["dex"])
    big_overlay = any(d.get("overlay", 0) > 4096 for d in rep["dex"])
    high_ent = any(d.get("entropy", 0) > 7.5 for d in rep["dex"])
    tiny_dex = all(d["size"] < 200 * 1024 for d in rep["dex"]) and len(rep["dex"]) <= 2

    if fdex_strong:
        rep["variant"] = "fdex-overlay"
        rep["generation"] = "second-generation-candidate"
    elif tiny_dex and (high_ent or big_overlay):
        rep["variant"] = "stub-loader"
        rep["generation"] = "first-generation-candidate"
    elif big_overlay:
        rep["variant"] = "overlay-unknown"
        rep["generation"] = "unknown"
    elif rep["families"]:
        rep["variant"] = "unknown"
        rep["generation"] = "unknown"
    else:
        rep["variant"] = "none"
        rep["generation"] = "no-loader-shell"

    if rep["families"]:
        rep["status"] = "known_shell"
    elif fdex_any or big_overlay:
        rep["status"] = "custom_shell"
    elif rep["variant"] == "none":
        rep["status"] = "no_shell"
    else:
        rep["status"] = "inconclusive"

    # ---- 4. 路由 ----
    route = {
        "fdex-overlay": "04-gen2-container → 05-dex-rebuild",
        "stub-loader": "03-dex-dump → 05-dex-rebuild",
        "overlay-unknown": "先查加载器行为再分叉（崩 01 节 1.3）",
        "unknown": "先查加载器行为再分叉（别把'没检出 fdex'当一代）",
        "none": "02-anti-debug / 06-ollvm-deobfuscation（so 层）",
    }
    rep["routing"] = {"next": route.get(rep["variant"], "人工判定")}
    rep["boundary_note"] = ("no_shell 只说明本次有界静态扫描未检出 APK 加载器壳，"
                            "不代表 so 里没有 VMP / OLLVM / 加密算法 / 远程下发代码")

    out = json.dumps(rep, ensure_ascii=False, indent=2)
    if "--json" in argv:
        p = argv[argv.index("--json") + 1]
        open(p, "w", encoding="utf-8").write(out)
        print("[+] 报告写入 " + p)
        print("  status=%s family=%s variant=%s generation=%s"
              % (rep["status"], rep["families"][0]["family"] if rep["families"] else "-",
                 rep["variant"], rep["generation"]))
        print("  route: " + rep["routing"]["next"])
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
