#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""壳/保护侦测总览：节熵 + 导入表 + .NET 判定 + 节名特征（PE/ELF 通用）

用法:
    python3 protect_scan.py suspect.exe [--json out.json]

输出:
    节名 / 原始大小 / 虚拟大小 / 熵、导入 DLL 与函数数、是否 .NET、
    疑似壳类型、建议下一步（配合 09/10/11 章）。

依赖:
    pip install pefile    （仅 PE 需要；ELF 走内置解析）
"""
import sys, os, re, json, math, struct
from collections import Counter


def ent(b):
    if not b:
        return 0.0
    c = Counter(b); N = len(b)
    return -sum(v / N * math.log2(v / N) for v in c.values())


UPX_SECTION = ("UPX0", "UPX1", "UPX2", "UPX3", "UPX!")
PACKER_SECTIONS = {
    "UPX": UPX_SECTION,
    "ASPack": (".aspack", ".adata"),
    "Enigma": (".enigma1", ".enigma2"),
    "MPRESS": (".MPRESS1", ".MPRESS2"),
    "PECompact": ("PEC2", "PECompact2"),
    "Themida": (".themida", ".winlice"),
}


def scan_pe(path):
    try:
        import pefile
    except ImportError:
        return {"error": "缺依赖：pip install pefile"}
    pe = pefile.PE(path)
    r = {"format": "PE", "sections": [], "warnings": []}
    for s in pe.sections:
        name = s.Name.decode(errors="replace").rstrip("\x00")
        r["sections"].append({
            "name": name,
            "raw": s.SizeOfRawData,
            "virt": s.Misc_VirtualSize,
            "entropy": round(s.get_entropy(), 2),
        })
    imps = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    r["import_dlls"] = len(imps)
    r["import_funcs"] = sum(len(i.imports) for i in imps)
    r["import_names"] = [i.dll.decode(errors="replace") for i in imps][:16]

    clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
    r["is_dotnet"] = bool(clr.VirtualAddress)
    r["entry_rva"] = "0x%x" % pe.OPTIONAL_HEADER.AddressOfEntryPoint

    names = [x["name"] for x in r["sections"]]
    hi = [x for x in r["sections"] if x["entropy"] > 7.2]
    r["high_entropy_sections"] = [x["name"] for x in hi]

    # 壳判定：节名优先；magic 字节搜索只在「伴随高熵节」时才算证据
    fam = None
    for k, sigs in PACKER_SECTIONS.items():
        if any(n in names or n.startswith(tuple(sigs)) for n in names):
            fam = k; break
    if fam is None and hi:
        data = open(path, "rb").read()
        for pat in (b"UPX!", b"upx!", b"UPX?"):
            if pat in data:
                fam = "UPX(改头)"; break

    r["packer_guess"] = fam
    if fam:
        r["next"] = "09-packed-pe-unpack"
    elif r["is_dotnet"]:
        r["next"] = "11-dotnet-reverse"
    elif r["import_funcs"] <= 8 and hi:
        r["warnings"].append("导入极少 + 高熵节 → 疑似未知壳，走 OEP dump + 修 IAT")
        r["next"] = "09-packed-pe-unpack（通用四步）"
    else:
        r["next"] = "直接静态分析；若要利用，走 10-binary-protection-bypass"
    return r


def scan_elf(path):
    data = open(path, "rb").read()
    r = {"format": "ELF"}
    if len(data) < 64:
        return {"error": "文件过小"}
    is64 = data[4] == 2
    e_type = struct.unpack_from("<H", data, 16)[0]
    e_machine = struct.unpack_from("<H", data, 18)[0]
    r["type"] = {2: "EXEC", 3: "DYN(PIE)"}.get(e_type, str(e_type))
    r["pie"] = e_type == 3
    r["arch"] = {183: "AArch64", 62: "x86_64", 40: "ARM", 3: "x86",
                 243: "RISC-V"}.get(e_machine, "0x%x" % e_machine)
    r["entropy"] = round(ent(data), 2)
    r["size"] = len(data)

    # ELF 没有"导入 DLL"概念，统一给出等价字段，避免下游拿到 None
    r["import_dlls"] = 0
    r["import_funcs"] = 0

    txt = data.decode("latin-1")

    # 壳/框架判定：字符串指纹优先
    marks = {
        "LSPlant":       ["LSPlant", "lsplant"],
        "Dobby":         ["Dobby", "dobby"],
        "Xposed":        ["Xposed", "de/robv/android/xposed"],
        "UPX":           [".UPX", "UPX!"],
        "Themida":       [".themida"],
        "Enigma":        [".enigma"],
        "ASPack":        [".aspack"],
        "OLLVM/Hikari":  ["Hikari", "hikari", "OLLVM", "ollvm"],
        "anti-debug":    ["ptrace", "/proc/self/maps", "TracerPid"],
    }
    hits = {}
    for name, pats in marks.items():
        n = sum(txt.count(p) for p in pats)
        if n:
            hits[name] = n
    if hits:
        r["framework_hits"] = hits

    # JNI 注册方式
    java_syms = re.findall(r"Java_[A-Za-z0-9_]{6,80}", txt)
    r["jni_static_count"] = len(set(java_syms))
    r["jni_sample"] = sorted(set(java_syms))[:6]
    r["jni_register"] = "dynamic(RegisterNatives)" if "RegisterNatives" in txt else (
        "static(Java_*)" if java_syms else "unknown")

    # 结论与路由
    if "UPX" in hits or "Themida" in hits or "Enigma" in hits or "ASPack" in hits:
        r["packer_guess"] = next(k for k in ("UPX", "Themida", "Enigma", "ASPack") if k in hits)
        r["next"] = "09-packed-pe-unpack"
    elif "LSPlant" in hits or "Dobby" in hits:
        r["packer_guess"] = "self-hook-shell(LSPlant/Dobby)"
        r["next"] = "02-anti-debug + 06-ollvm-deobfuscation + 07-vmp-devirtualization"
    elif "OLLVM/Hikari" in hits:
        r["next"] = "06-ollvm-deobfuscation"
    elif "anti-debug" in hits:
        r["next"] = "02-anti-debug"
    else:
        r["next"] = "10-binary-protection-bypass（先 checksec）"
    return r


def main(argv):
    if not argv:
        print(__doc__); return 1
    p = argv[0]
    if not os.path.isfile(p):
        print("[!] 不存在: " + p); return 2
    head = open(p, "rb").read(4)
    rep = scan_pe(p) if head[:2] == b"MZ" else scan_elf(p)

    out = json.dumps(rep, ensure_ascii=False, indent=2)
    if "--json" in argv:
        dst = argv[argv.index("--json") + 1]
        open(dst, "w", encoding="utf-8").write(out)
        print("[+] 写入 " + dst)
        if rep.get("sections"):
            print("  节: " + ", ".join("%s(%.2f)" % (s["name"], s["entropy"]) for s in rep["sections"]))
        print("  导入: dll=%s funcs=%s" % (rep.get("import_dlls"), rep.get("import_funcs")))
        print("  .NET=%s  packer=%s" % (rep.get("is_dotnet"), rep.get("packer_guess")))
        print("  下一步: " + str(rep.get("next")))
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
