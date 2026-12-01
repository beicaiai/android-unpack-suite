---
name: android-dex-unpack
description: 中文触发：一代壳脱壳、整体加密、内存 dump DEX、frida-dexdump、panda-dex-dumper、BlackDex、FART、脱壳机 ｜ 一代（整体 DEX 加密 / stub-loader）与通用 DEX 内存获取：内存扫描、ClassLoader 枚举、脱壳机选型、dump 结果核验。产出可反编译的 DEX 集合。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [脱壳, 内存dump, frida-dexdump, BlackDex, FART, 一代壳]
---
# 一代壳脱壳 / DEX 内存获取

> **完成判据不是"dump 出文件"，是"dump 出的 DEX 里含目标包自己的类与核心业务方法"。**
> 只拿到 framework / boot DEX = 采集失败，必须回头改判代际。

## 何时使用

- `android-shell-detect` 判为 `stub-loader` / 一代候选
- 需要通用 DEX 获取能力（不管什么壳，先把内存里的 dex 捞出来看）
- 二代壳的**辅助证据采集**（但重建方法体不走这条，走 `android-gen2-dex-unpack`）

---

## 1. 采集手段（按代价从低到高）

### 1.1 frida-dexdump（最省事，先试这个）

```bash
pip install frida-dexdump
frida-dexdump -U -f com.target.app -d
# 产出 ./<pkg>/*.dex
```

### 1.2 内存扫 DEX magic（可控性最好）

见 `_scripts/dex_scan.js`：枚举 maps → 搜 `dex\n035` → 按 header `file_size` 落盘，**三次采样**（壳分阶段释放）。

```bash
frida -U -f com.target.app -l _scripts/dex_scan.js --no-pause
adb pull /data/local/tmp/ dex_out/
```

### 1.3 ClassLoader 枚举 + DexFile 遍历

```javascript
Java.perform(function () {
  Java.enumerateClassLoaders({
    onMatch: function (loader) {
      try {
        var list = loader.getDexFileList();       // 部分 ROM 无此 API，失败则走 maps
        console.log("[loader] " + loader + " dex=" + list);
      } catch (e) {}
    },
    onComplete: function () {}
  });
});
```

### 1.4 脱壳机（免 frida，适合检测 frida 的壳）

| 工具 | 形态 | 适用 | 说明 |
|---|---|---|---|
| **FART** | 刷 ROM / Frida 版 | 一代 + 二代 | ART 主动调用全方法，覆盖最全 |
| **BlackDex** | 免 root APK | 一代 + 二代 | 装上选目标即可，无命令行 |
| **Youpk** | AOSP 改版 | 二代抽取 | `dumpMethod` 全覆盖 |
| **panda-dex-dumper** | 原生二进制 + adb | 一代 | 需 root（ptrace attach） |
| **frida-dexdump** | Python | 一代 | 无 root 也可（可 attach 的进程） |

> 壳检测 frida 时先走 `android-anti-debug`，或直接换脱壳机/内核注入路线。

### 1.5 最后手段：直接读进程内存

```bash
adb shell "cat /proc/<PID>/maps" > maps.txt
# 定位 dalvik-LinearAlloc / [anon:dalvik-...] 区段，按 maps 的 start/end 用 dd 拉
adb shell "su -c 'dd if=/proc/<PID>/mem of=/sdcard/dump.bin bs=4096 skip=<start/4096> count=<len/4096>'"
# 再在 dump.bin 里按 dex magic 切分
```

---

## 2. dump 结果核验（关键，别跳过）

```bash
# 2.1 头部自检 + checksum 修复
python3 _scripts/dex_fix.py --check dump/*.dex
python3 _scripts/dex_fix.py dump/*.dex

# 2.2 到底是不是目标 app 的 dex？
baksmali d dump/classes.dex -o smali
grep -rl "Lcom/target/" smali | head
# 也可以直接看包名描述符
grep -rhoE '^Lcom/[a-z0-9_]+/[a-z0-9_/]+;' smali | sort -u | head -20

# 2.3 方法体完整度
python3 - <<'PY'
import re, glob
tot = empty = 0
for f in glob.glob("smali*/**/*.smali", recursive=True):
    s = open(f, encoding='utf-8', errors='ignore').read()
    for m in re.findall(r'\.method[\s\S]*?\.end method', s):
        tot += 1
        body = re.sub(r'^\s*\.(method|end method|line|local|param|annotation|prologue|registers|locals).*$', '', m, flags=re.M)
        if not re.search(r'\b(invoke|move|const|new|iput|iget|sget|return-|if-|goto)\b', body):
            empty += 1
print(f"methods={tot} empty={empty} ratio={empty/max(tot,1):.1%}")
PY
```

判据：

| 结果 | 含义 | 下一步 |
|---|---|---|
| 含 `Lcom/<target>/...` 且空方法比 < 5% | 一代采集成功 | 进 `android-dex-rebuild` 验收 |
| 只有 `Ljava/` `Landroid/` | **采集失败**（只拿到 framework） | 回 `android-shell-detect` 重判代际 |
| 含目标类但空方法 > 10% | 二代抽取特征 | 转 `android-gen2-dex-unpack` |
| magic 不对 / file_size 不符 | dump 越界或截断 | 重采，缩小扫描区段 |

---

## 3. 合并与验收

```bash
# 合并到新 APK（保持原包不动）
cp target.apk patched.apk
cd dump && zip -0 ../patched.apk classes.dex classes2.dex 2>/dev/null

# 全量反编译验收
jadx -d jadx_out patched.apk
# 检查核心业务链：登录 / 加密 / 网络层 是否能读出可理解的 Java
grep -rn "onCreate\|encrypt\|decrypt\|sign" jadx_out/sources | head -20
```

---

## 4. 完成判据

- [ ] dump 目录里每个 dex 都过了一遍 `dex_fix.py --check`
- [ ] 至少一个 dex 里能找到**目标包自己的类描述符**
- [ ] 空方法比 < 5%（若 > 10% 已转二代流程并有理由）
- [ ] `jadx` 全量反编译无致命错误，核心业务链可读
- [ ] 原始 APK 未被修改（改动落在副本上）
- [ ] 采集方式、工具版本、采样时机（几次、间隔）都记下来了

## 5. 交下一棒

| 情况 | 下一棒 |
|---|---|
| DEX 完整，只是要改代码/重打包 | `android-dex-rebuild` |
| DEX 有空洞、code_off 被抽走 | `android-gen2-dex-unpack` |
| 关键方法变 native | `android-vmp-devirtualization` 先判是不是真 VM |
