---
name: android-gen2-dex-unpack
description: 中文触发：二级跳转、容器解密、fdex 解析、sm4 密钥扫描、加密段还原、unidbg 重放 ｜ 二代抽取型壳的容器与解密专章：段结构解析、加密算法判定、密钥扫描、离线前缀生成、unidbg 重放 native 解密函数。是 android-dex-rebuild 的前置取证环节。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [容器解密, fdex, sm4密钥, 加密段, unidbg, 二代容器]
---
# 二代壳容器解密（fdex / 加密段）

> 本技能只管**容器与解密**；方法体映射重建走 `android-dex-rebuild`。
> 拆开的原因：解密失败的排查面和重建失败的排查面完全不同，混在一起会互相掩盖。

## 何时使用

- `android-shell-detect` 报 `fdex-overlay`
- 手上有加密段但不知道算法/密钥/边界
- 想在 unidbg 里重放 so 的解密函数，避开真机与反调试

---

## 1. 段结构解析

```bash
python3 <<'PY'
import struct, zipfile, math
from collections import Counter
def ent(b):
    c=Counter(b); N=len(b)
    return -sum(v/N*math.log2(v/N) for v in c.values()) if N else 0
z=zipfile.ZipFile("target.apk")
for n in z.namelist():
    if not n.endswith(".dex"): continue
    b=z.read(n)
    if b[:4]!=b"dex\n": continue
    data_off,data_size=struct.unpack_from("<II",b,0x24)
    ve=data_off+data_size
    ov=b[ve:]
    print(f"{n} overlay={len(ov)} entropy={ent(ov):.2f}")
    pos=0
    while True:
        i=ov.find(b"fdex",pos)
        if i<0: break
        seg=ov[i:i+64]
        print(f"  seg@0x{i:x} head={seg[:16].hex()} entropy_64={ent(seg):.2f}")
        pos=i+4
PY
```

记录：段数、每段首 16 字节、段熵、是否 16 对齐、段间是否有长度字段。

---

## 2. 算法判定决策

```
段熵 ≈ 8.0 且长度 16 对齐           → 分组密码（AES-CBC/ECB 或 SM4-ECB/CBC）
段头明文 + 段身高熵                  → 头不加密，身加密
段内熵低且有重复                     → XOR / 简单替换 / 压缩
同一 APK 多段熵不同                  → 分段不同加密或部分明文
```

**只有证实**「标准 SM4-ECB + 所述容器结构」才能用现成 SM4 适配器。否则一律按 IO 分析（已知明文/已知密文对）求变换。

---

## 3. 密钥扫描

```bash
# 思路：so 常量池 → 16 字节候选 → 逐段试解 → 命中 dex\n035 即中
python3 _scripts/key_scan.py lib/arm64-v8a/libDexHelper.so --seg encrypted_seg.bin --algo sm4
```

脚本要点：

- 扫 `.rodata` / `.data` / `.data.rel.ro` 段里的 16 字节对齐候选
- 每个候选对密文段试解**前 8 字节**（dex magic `64 65 78 0a 30 33 35 00`），命中即记录
- 命中后再解整段，校验 `file_size` 与段长是否自洽
- 输出候选表（偏移 / 密钥 hex / 命中段 / 置信度）

**密钥不是壳家族参数**：同一个厂商不同 APK 的密钥不同，不要跨样本复用。

---

## 4. 离线前缀生成（顺序不能反）

```
1. 用命中的密钥离线解密【全部】段
2. 拼接成完整 DEX，校验 magic / file_size / map_list
3. baksmali 试解一遍 —— 能全量反汇编 = 密钥与范围正确
4. 输出前缀 DEX（供 android-dex-rebuild 做方法映射）
5. 设备侧结果只做独立比对，不作为交付依据
```

先离后再上机，是因为设备内解密结果受运行时状态影响，不可复现。

---

## 5. unidbg 重放 native 解密

```java
public class Dec extends AbstractJni {
    public static void main(String[] a) {
        AndroidEmulator emu = new AndroidEmulator(
            new File("unidbg-android/src/test/resources/rootfs"), null, false, new MyAndroidBoard());
        VM vm = emu.createDalvikVM();
        vm.setVerbose(true);
        Module mod = vm.loadLibrary(new File("libtarget.so"), true);
        DvmClass c = vm.resolveClass("com/target/Native");
        // 按实际签名：常见 (byte[] src, int off, int len) -> byte[]
        System.out.println(c.callStaticJniMethodObject(emu,
            "dec([BII)[B", new byte[]{/* 段密文 */}, 0, 0));
    }
}
```

环境缺依赖时的处理原则：

| 缺什么 | 怎么做 |
|---|---|
| Java 方法/字段 | 按实际调用链补真实实现，不许 catch-all |
| 文件/属性 | 按真机取值喂入，并记录来源 |
| 系统调用 | 补 stub 并标注为"模拟值" |
| 熵/随机 | 固定种子，保证可复现 |
| 实在补不上 | 转真机采集，把该路径标为"仅设备证据" |

---

## 6. 完成判据

- [ ] 段数与段边界**用解密后长度核对过**，不是只数 `fdex` 出现次数
- [ ] 算法判定有依据（熵 / 已知明文 / 对齐），不是"看着像 SM4"
- [ ] 密钥有扫描记录（候选表 + 命中证据），且注明本样本专用
- [ ] 离线解密结果能全量 baksmali
- [ ] unidbg harness 能复现（若用了），缺的环境依赖已列出并标注

## 7. 交下一棒

解密出的 DEX → `android-dex-rebuild`（方法映射 + 重建 + 三关验收）。
