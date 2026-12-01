#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""盲扫 16 字节密钥候选（SM4 / AES-128 场景）

用法:
    python3 key_scan.py libDexHelper.so --seg encrypted_seg.bin [--algo sm4|aes] [--json out.json]

思路:
    扫 so 里 16 字节对齐候选 → 用候选解密密文段前 16 字节 →
    命中 dex magic（64 65 78 0a 30 33 35 00）即认为密钥成立 → 解全段校 file_size。

前提:
    需要 pycryptodome（AES）或 gmssl（SM4）：
        pip install pycryptodome
        pip install gmssl
    缺依赖时脚本会明确报"缺什么"，不静默降级。

注意:
    密钥不是壳家族参数。同厂商不同 APK 的密钥不同，不要跨样本复用。
"""
import sys, os, json, struct

DEX_MAGIC = b"dex\n035\x00"


def cand_offsets(blob, min_len=16):
    """粗筛：把所有 16 字节对齐位置都当候选（数量可控，实测毫秒级）"""
    for i in range(0, len(blob) - 15, 16):
        yield i, blob[i:i + 16]


def try_decrypt(key, ct, algo):
    if algo == "aes":
        try:
            from Crypto.Cipher import AES
        except ImportError:
            raise SystemExit("缺依赖：pip install pycryptodome")
        return AES.new(key, AES.MODE_ECB).decrypt(ct[:16])
    else:  # sm4
        try:
            from gmssl.sm4 import CryptSM4, SM4_DECRYPT
        except ImportError:
            raise SystemExit("缺依赖：pip install gmssl")
        c = CryptSM4()
        c.set_key(key, SM4_DECRYPT)
        return c.crypt_ecb(ct[:16])


def main(argv):
    if len(argv) < 2:
        print(__doc__); return 1
    so = argv[0]
    seg = None
    algo = "sm4"
    if "--seg" in argv:
        seg = argv[argv.index("--seg") + 1]
    if "--algo" in argv:
        algo = argv[argv.index("--algo") + 1].lower()
    if not seg or not os.path.isfile(seg):
        print("[!] 需要 --seg <密文段文件>"); return 2

    blob = open(so, "rb").read()
    ct = open(seg, "rb").read()
    if len(ct) < 32:
        print("[!] 密文段太短（<32B），无法判定"); return 2

    hits = []
    tested = 0
    for off, key in cand_offsets(blob):
        tested += 1
        try:
            pt = try_decrypt(key, ct, algo)
        except SystemExit:
            raise
        except Exception:
            continue
        if pt[:8] == DEX_MAGIC:
            # 命中：再解全段并核 file_size
            ok = None
            try:
                import binascii
                full_pt = b""
                for i in range(0, len(ct) - 15, 16):
                    full_pt += try_decrypt(key, ct[i:i + 16], algo)
                if len(full_pt) >= 0x24:
                    fs = struct.unpack_from("<I", full_pt, 0x20)[0]
                    ok = (fs == len(full_pt)) or (fs <= len(full_pt))
                hits.append({"so_offset": "0x%x" % off, "key_hex": key.hex(),
                             "algo": algo, "file_size_ok": ok})
            except Exception as e:
                hits.append({"so_offset": "0x%x" % off, "key_hex": key.hex(),
                             "algo": algo, "file_size_ok": None, "err": str(e)})

    rep = {"so": os.path.abspath(so), "algo": algo, "tested": tested, "hits": hits}
    out = json.dumps(rep, ensure_ascii=False, indent=2)
    if "--json" in argv:
        p = argv[argv.index("--json") + 1]
        open(p, "w", encoding="utf-8").write(out)
        print("[+] 写入 " + p)

    if hits:
        print("[+] 命中 %d 个候选：" % len(hits))
        for h in hits:
            print("    so+%s key=%s file_size_ok=%s" % (h["so_offset"], h["key_hex"], h["file_size_ok"]))
        print("\n提醒：本密钥仅对该样本有效，不要跨 APK 复用。")
    else:
        print("[-] %d 个候选中无命中。" % tested)
        print("    排查方向：")
        print("      1) 算法不是 %s（试 --algo 另一个）" % algo)
        print("      2) 不是 ECB（CBC 需 IV；分段加密需先对齐段边界）")
        print("      3) 段头明文、只有段身加密（先剥离段头再试）")
        print("      4) 密钥是运行时派生的（走 unidbg 重放解密函数，见 04-gen2-container 第 5 节）")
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
