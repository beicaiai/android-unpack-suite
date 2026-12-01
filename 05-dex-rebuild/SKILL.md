---
name: android-dex-rebuild
description: 中文触发：函数抽取壳、二代壳、fdex 容器、方法体回填、code_off 重建、dex 修复、smali 重打包 ｜ 二代抽取型壳的完整还原：容器 triage → native 解密重放 → 方法体映射重建 → 头修复 → 核心业务链验收。也用于一代 dump 后的 dex 修复与重打包。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [方法体重建, code_off, dex修复, 函数抽取壳, smali]
---
# 二代抽取壳还原 / DEX 重建

> **入口条件很低**：只要出现 `fdex` 容器、`dexdata0`、或稀疏占位 `CodeItem`（`code_off == 0`），
> 就应该进这条流程。**不要等"整进程 dump 成功"或"拿到密钥"才开始**——那些是本流程的产出，不是前提。

## 何时使用

- `android-shell-detect` 判为 `fdex-overlay` / 二代候选
- 一代 dump 后发现空方法比 > 10%（说明是抽取型）
- 有 `code_off == 0` 的占位方法，已能映射到真实方法体
- 需要「按 descriptor 精确重建 + 结构校验」而不是"整包重来"

---

## 1. 容器 triage（先看结构，别急着解密）

```bash
python3 - <<'PY'
import struct, zipfile
z = zipfile.ZipFile("target.apk")
for n in z.namelist():
    if not n.endswith(".dex"): continue
    b = z.read(n)
    if b[:4] != b"dex\n": continue
    file_size = struct.unpack_from("<I", b, 0x20)[0]
    data_off, data_size = struct.unpack_from("<II", b, 0x24)
    valid_end = data_off + data_size
    overlay = b[valid_end:]
    print(f"{n}: declared={file_size} actual={len(b)} overlay={len(overlay)} "
          f"dexdata0={b'dexdata0' in b[valid_end:valid_end+4096]} "
          f"fdex_count={b.count(b'fdex')} eof_fdex={b.rstrip().endswith(b'fdex')}")
    # 段头候选：fdex 标记附近通常是段描述
    for i in range(min(len(overlay), 0x2000)):
        if overlay[i:i+4] == b"fdex":
            print(f"    fdex @ overlay+0x{i:x}")
PY
```

要记录的事实：

- 主 DEX `valid_data_end` 与真实 overlay 起止
- `fdex` 候选段数（**候选**，须与解密后长度核对）
- 每个段的长度字段 / 对齐 / 是否加密（熵值）

---

## 2. 加密方式判定（算法未知就按 IO 分析，不许套壳家族参数）

| 观察 | 方向 |
|---|---|
| 段熵 ≈ 8.0 且长度是 16 的倍数 | 分组密码（AES / SM4） |
| 只在段头有固定魔数，其余高熵 | 段头明文 + 数据加密 |
| 段内有规律重复 | XOR / 流式加密 |
| 首段能被普通 dex magic 解出 | 前缀明文，后续段加密 |

**标准 SM4-ECB 只有在"证实"之后才能套用**。密钥、加密范围、段数、对齐**不是壳家族参数**，每个 APK 都要重新求。

### 2.1 密钥扫描（SM4 场景）

```bash
# 先切出密文段（段边界由容器 triage 给出）
python3 _scripts/container_triage.py target.apk --json triage.json

# 盲扫：扫 so 里 16 字节对齐候选 → 逐一对密文段试解 → 命中 dex magic 即密钥
python3 _scripts/key_scan.py lib/arm64-v8a/libDexHelper.so \
        --seg encrypted_seg.bin --algo sm4 --json keys.json

# 换算法再试（AES-128 场景）
python3 _scripts/key_scan.py lib/arm64-v8a/libDexHelper.so \
        --seg encrypted_seg.bin --algo aes --json keys_aes.json

# 老名字仍可用（转发到 key_scan.py）
python3 _scripts/sm4_key_scan.py lib/arm64-v8a/libDexHelper.so --seg encrypted_seg.bin
```

依赖：`pip install gmssl`（SM4）或 `pip install pycryptodome`（AES）。缺依赖时脚本明确报缺什么，不静默降级。

### 2.2 离线前缀生成（先离后再上机）

```
1. 用候选密钥离线解密全部段 → 生成前缀（未加密的 dex 头 + map_list）
2. 用 baksmali 试解 → 能完整反汇编则密钥正确
3. 设备侧只作诊断与独立比对，交付以离线结果为准
```

> 顺序很重要：**先在完整捕获集上找密钥、离线生成前缀，再交付**。设备上现解的结果只用于交叉验证。

---

## 3. native 解密重放（unidbg，免真机免反调试）

```java
// 目标：直接跑 so 里的解密函数，绕过一切 Java 层与反调试
public class Dec extends AbstractJni {
    public static void main(String[] a) {
        AndroidEmulator emu = new AndroidEmulator(
            new File("unidbg-android/src/test/resources/rootfs"), null, false, new MyAndroidBoard());
        VM vm = emu.createDalvikVM();
        vm.setVerbose(true);
        Module mod = vm.loadLibrary(new File("libtarget.so"), true);

        // 按实际签名调：通常是 (byte[] src, int off, int len, byte[] dst) 或返回指针
        DvmClass c = vm.resolveClass("com/target/Native");
        System.out.println(c.callStaticJniMethodObject(emu,
            "decrypt([BII)[B", new byte[]{/* 密文段 */}, 0, 0));
    }
}
```

缺 Java 方法/字段时**逐个按证据补齐**，不许写 catch-all stub（否则行为与真机不符，结论作废）。

---

## 4. 方法体重建（核心，必须按 descriptor 精确映射）

```text
对每个待修方法：
  1. 记录：class descriptor / method name / prototype / DEX method index / 原 code_off
  2. 记录：采集来源（哪次 run、哪个地址、原始 DEX 偏移与长度）
  3. 反汇编该段为 smali，贴回对应 .smali 文件的 .method … .end method
  4. 校验：assembled 后的 code 长度与原捕获长度一致（或差异有解释）
```

**禁止**：往原 DEX 里插未证字节；用"猜的"寄存器数/参数；跳过 descriptor 对账。

### 批量修复：`rebuild_methods.py`

手工贴几十上百个方法必然出错，用脚本按映射表批量做，并在贴之前先对账。

```bash
# 1) 扫描 smali，把所有空方法导成映射表模板（自动判空：只剩 return/常量置零/nop）
python3 _scripts/rebuild_methods.py --init-map map.tsv --smali-dir out/apk_dec/smali

# 2) 从 dump 出的 DEX 反汇编每个方法体，存成 bodies/*.smali，在模板里填 body_file 列
#    映射表格式（TSV）：
#    class                method   proto       body_file                 src_addr  src_len
#    Lcom/target/Native;  decrypt  ([BII)[B    bodies/Native_decrypt.smali  0x7a1c   0x2c4

# 3) 先校验（不修改文件，检查 descriptor 能否对上）
python3 _scripts/rebuild_methods.py --check map.tsv --smali-dir out/apk_dec/smali

# 4) 校验通过后执行贴回（自动 .bak 备份）
python3 _scripts/rebuild_methods.py --apply map.tsv --smali-dir out/apk_dec/smali

# 5) 贴完做头修复
python3 _scripts/rebuild_methods.py --fix-dex rebuilt/classes*.dex
```

脚本会拦住这几类错误，**不静默通过**：

| 情况 | 行为 |
|---|---|
| smali 文件不存在 | 报错并跳过该条，不中断其余 |
| 映射表里找不到该方法（descriptor 对不上） | 报错，列出 proto 与 class，提示排查方向 |
| 方法体是空文件 | 拒绝用空体覆盖（否则等于没修） |
| 原方法已有实质指令 | 打印警告（`原有 N 行实质指令，将被覆盖`），让你确认不是贴错位置 |
| 方法体带 BOM | 自动剥掉（Windows 记事本存的文件常带，直接拼进 smali 会让 baksmali 报错） |

退出码：`0` 全成功 / `2` 映射表格式错 / `3` 有方法对不上 / `4` 缺 baksmali-smali。

### 头修复

```bash
python3 _scripts/dex_fix.py rebuilt/classes*.dex
# checksum = adler32(bytes[12:])
# signature = sha1(bytes[32:])
# 若 map_list / method_ids 偏移错，用 smali/dexlib2 重排后重新组装
```

---

## 5. 验收（三关，全过才算完）

```bash
# 关一：结构
python3 _scripts/dex_fix.py --check rebuilt/classes*.dex

# 关二：全量反汇编 + 空方法比量化
for d in rebuilt/classes*.dex; do baksmali d "$d" -o "smali_$(basename $d .dex)"; done
python3 _scripts/method_ratio.py smali_classes*.dex     # 判据：空方法比 < 5%

# 关三：核心业务链（这是最终判据）
jadx -d out_jadx rebuilt_apk.apk
grep -rn "onCreate\|login\|encrypt\|decrypt\|sign\|token" out_jadx/sources | head -30
```

`method_ratio.py` 把「空方法比 < 5%」这个判据量化，不用肉眼数：

```bash
python3 _scripts/method_ratio.py smali_dir [smali_dir2 ...]     # 多目录一起统计
python3 _scripts/method_ratio.py --json ratio.json smali_dir    # 落 JSON
```

它按 smali 语法判空（方法体只剩 `return-*` / `const/4 vN, 0x0` / `nop`），
比 grep 数 `return null` 准得多——有些方法写的是 `const/4 v0, 0x0; return-object v0`，grep 抓不到。

| 关 | 判据 |
|---|---|
| 结构 | 每个 dex 的 magic / file_size / checksum / signature 全部自洽 |
| 反汇编 | baksmali 全量无错；空方法比 < 5% |
| 业务链 | 登录 / 加密 / 网络层能读出可理解逻辑（不是一堆 `return null`） |

---

## 6. 异常分支

| 现象 | 处理 |
|---|---|
| 解密后 baksmali 报 `invalid instruction` | 段边界错或解密不完整 → 回第 1 节核对段长 |
| 空方法比降不下去 | 漏了某些 ClassLoader / 方法未被调用触发 → 打业务点触发更多路径 |
| 还原后仍调 `JniLib.cV/cI/cL` 之类桥接 | 不一定是 VMP；**先按 `android-vmp-devirtualization` 的判据证明有没有内层字节码 VM** |
| 段数对不上 | `fdex_trailer_count` 只是候选，以解密后 DEX 长度为准 |

---

## 7. 完成判据

- [ ] 原 APK、原 DEX 均未被修改，改动全在副本
- [ ] 每个修复方法都有 descriptor + 来源地址 + 长度三件套
- [ ] 三关验收全过，且业务链证据留档
- [ ] 产出目录结构：`<apk名>-unpacked/` 顶层放 `classes*.dex`，旁边留映射表、校验报告、jadx 输出
- [ ] 若存在残留 JNI 桥接，已单独列出并说明"未证明是 VMP"
