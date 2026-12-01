---
name: android-shell-detect
description: 中文触发：加壳识别、壳类型判定、加固厂商识别、第几代壳、fdex 容器、stub loader、360加固、腾讯乐固、爱加密、梆梆、百度、阿里、娜迦、T盾、网易易盾、顶象、通付盾、几维安全 ｜ 静态判定 Android APK 是否加壳、属于哪个厂商家族、属于第几代（一代整体加密 / 二代函数抽取 / 三代 VMP / 四代白盒），输出结构化报告与下一步脱壳路线。覆盖 16 家主流加固。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [加壳识别, 壳类型, 加固识别, 第几代壳, fdex, stub loader, 壳家族, 360加固, 乐固, 爱加密, 梆梆, 娜迦, 易盾, 顶象]
---

# Android 加壳识别（壳家族 / 代际 / 路线）

> **硬规则（先读这句）**：**壳家族 ≠ 代际**。看到 `Bangcle` / 乐固 / 360 不能直接决定脱壳方法——
> 同一家厂商既有一代整体 DEX 加密，也有二代函数抽取，还有三代 VMP。**按结构证据分叉，不按家族名分叉。**

## 何时使用

- 拿到一个 APK，不知道有没有加壳
- 知道加壳但不知道该走「整 DEX 内存 dump」还是「方法抽取重建」
- 需要一份可存档、可复核的判定报告（含 SHA-256 与证据行）
- 需要判断目标厂商，好去查该厂商的已知特性

## 输入

只要求：`target.apk` 路径。可选 `--json out.json` 把报告落盘。

## 一键跑

```bash
# 基础判定（人读）
python3 _scripts/shell_detect.py target.apk

# 落 JSON（后续技能消费这份报告）
python3 _scripts/shell_detect.py target.apk --json shell.json

# 容器布局深查（overlay 边界 / 熵剖面 / fdex 候选）
python3 _scripts/container_triage.py target.apk --json triage.json

# 无样本时先自测脚本可用性（造一个假 APK 跑全链）
python3 _scripts/selftest.py
```

`container_triage.py` 的输出确认「段边界在哪」，是下一步切密文段、算熵、判代际的输入。
两个脚本都是标准库实现，无第三方依赖。

## 输出契约

一份 JSON 报告，字段固定：

```json
{
  "apk_sha256": "...",
  "status": "known_shell | custom_shell | no_shell | inconclusive",
  "family": "qihoo-360-jiagu | ... | null",
  "variant": "fdex-overlay | stub-loader | unknown",
  "generation": "first-generation-candidate | second-generation-candidate | unknown",
  "container_layout": "...",
  "fdex_trailer_count": 0,
  "valid_data_end": "0x...",
  "evidence": ["..."],
  "routing": { "next_skill": "android-dex-unpack | android-gen2-dex-unpack | inspect-loader-first" }
}
```

**完成 = 家族/变体/路线都有证据支撑，且原始 APK 未被修改。完成 ≠ 已经脱壳。**

---

## 1. 三类静态信号（必须交叉，不许单点定罪）

### 1.1 包结构与熵

```bash
# 结构
unzip -l target.apk | grep -Ei '\.dex$|^lib/|^assets/' | head -60

# 熵：正常 dex ≈ 6.0–6.5；加密后 > 7.5
python3 - <<'PY'
import math, zipfile
from collections import Counter
z = zipfile.ZipFile("target.apk")
for n in z.namelist():
    if not (n.endswith(".dex") or n.startswith("assets/")): continue
    b = z.read(n); c = Counter(b); N = len(b)
    H = -sum(v/N*math.log2(v/N) for v in c.values()) if N else 0
    print(f"{H:5.2f} {len(b):>9} {n}")
PY
```

### 1.2 厂商特征总表（16 家）

**一档：命中即高置信（专属 SO 名或专属路径）**

| 厂商 | 关键 SO / 文件 | stub 类名 |
|---|---|---|
| **360 加固** | `libjiagu.so` `libjiagu_art.so` `libjiagu_a64.so` `libjiagu_x86.so` `assets/libjiagu*.so` `assets/libjiagu_data.bin` | `com.stub.StubApp` `com.qihoo.util.StubApp` `com.qihoo.util.*` |
| **腾讯乐固（旧）** | `libshella.so` `libshellx.so` `libshell-super.2019.so` `libshell*.so`、加密 `classes0.dex`、`assets/0OO00l111l1l` | `com.tencent.StubShell.TxAppEntry` |
| **腾讯御安全（新）** | `libtup.so` `libshell*.so` `libtosprotection*.so`、`assets/0OO00l111l1l` | `com.tencent.bugly.legu.*` |
| **爱加密** | `libexec.so` `libexecmain.so` `libiawm*.so`、`ijiami.dat` `assets/ijiami.ajm` `assets/ijiami.dat` | `com.shell.SuperApplication` `s.h.e.l.l.S` `com.shell.NativeStub` |
| **梆梆** | `libsecexe.so` `libsecmain.so` `libsecshell.so` `libDexHelper.so` `libSecShell*.so` | `com.secneo.apkwrapper.AW` `com.secneo.apkwrapper.ApplicationWrapper` |
| **百度加固** | `libbaiduprotect.so` `libbaiduprotect_x86.so` `libbaiduprotect_a64.so` | `com.baidu.protect.StubApplication` `com.baidu.protect.*` |
| **阿里聚安全** | `libmobisec.so` `libfakejni.so` `libsgmain.so` `libsgmainso-*.so`、`aliprotect.dat`、`assets/*.dat` | `com.ali.mobisecenhance.StubApplication` |
| **娜迦** | `libchaosvmp.so` `libddog.so` `libfdog.so` `libnagaina.so` `libnagai*.so` | `com.nagain.b` `com.nagain.*` |
| **网易易盾** | `libopenDexHelper.so` `libnesec.so` `libnetsec*.so` | `com.netease.nis.wrapper.MyApplication` |
| **顶象 / T 盾** | `libtianshu.so` `libtdx*.so` `libdingxiang*.so` | `com.dingxiang.*` `com.taobao.wireless.security.*` |

**二档：需要与其他信号组合（通用名易撞车）**

| 厂商 | 特征 | 说明 |
|---|---|---|
| **通付盾** | `libegis*.so` `libegisbox*.so` | 金融类常见 |
| **几维安全（Kiwi）** | `libkwscmm.so` `libkwscr.so` `libkwslinker.so` | |
| **盛大 / 桔梆** | `libsgio.so` `libjb*.so` | |
| **Virbox Protector** | `libvbox*.so` `libvprotect*.so` | 深盾科技 |
| **腾讯 VMP / 自研** | 单个 `lib*.so` > 3MB + 大量 native 桩 | 需结合代际判定 |
| **奇安信 / 长亭等自研** | 无已知签名，但高熵 + 少导入 | 走 custom_shell |

```bash
# 批量扫（用 basename 匹配，避免路径差异漏检）
unzip -l target.apk | grep -Eo 'lib/[^/]+/lib[^ ]+\.so' | sed 's#.*/##' | sort -u
strings -a lib/arm64-v8a/*.so 2>/dev/null | \
  grep -Ei 'jiagu|secexe|secneo|ijiami|nagaina|mobisec|baiduprotect|nesec|chaosvmp|tianshu|tdx|sgmain|egis|kwscm|vbox|sgio' | sort -u

# stub 类名（dex 里搜字符串最快）
unzip -p target.apk classes.dex 2>/dev/null | strings | \
  grep -Ei 'StubApp|StubShell|SuperApplication|ApplicationWrapper|apkwrapper|mobisecenhance|baidu\.protect|nis\.wrapper|dingxiang' | sort -u
```

### 1.3 容器 / 数据布局（决定代际的关键）

```bash
python3 - <<'PY'
import struct, zipfile
z = zipfile.ZipFile("target.apk")
for n in z.namelist():
    if not n.endswith(".dex"): continue
    b = z.read(n)
    if len(b) < 0x70 or b[:4] != b"dex\n":
        print(f"{n}: 非标准 dex 头"); continue
    file_size = struct.unpack_from("<I", b, 0x20)[0]
    data_size = struct.unpack_from("<I", b, 0x68)[0]   # 注意：0x68=size, 0x6C=off
    data_off  = struct.unpack_from("<I", b, 0x6C)[0]
    valid_end = data_off + data_size
    tail = b[valid_end:valid_end+4096]
    print(f"{n} declared={file_size} actual={len(b)} valid_data_end=0x{valid_end:x} "
          f"overlay={max(0,len(b)-valid_end)} dexdata0={b'dexdata0' in tail} "
          f"fdex={b.count(b'fdex')} eof_fdex={b.rstrip().endswith(b'fdex')}")
PY
```

判据：

| 观察 | 结论 |
|---|---|
| 主 DEX 有效数据区之后有大段 overlay，附近有 `dexdata0` | 二代容器（`fdex-overlay`）候选 |
| 内部有候选 `fdex` 段、文件以 `fdex` 结尾 | 二代强证据 |
| 小型启动 DEX + 加载器关系，无可见容器 | 一代候选（`stub-loader`） |
| 只有家族命中，无变体证据 | `variant=unknown`，先查加载器行为 |

`fdex_trailer_count` 只是**候选**段数；真实段数须用解密后的 DEX 长度与容器边界核对。

---

## 2. 代际判定表（决定后面走哪条）

| 代际 | 结构特征 | 判定动作 |
|---|---|---|
| **一代**：整体 DEX 加密 | `classes.dex` 熵 > 7.5 / 只有几百字节 stub dex / 加密 payload 在 `assets/` | 跑上节 1.3 脚本，看 overlay |
| **二代**：函数抽取 | dex 能反编译但方法体是 `return null` / `nop`；`code_off == 0` | baksmali 后统计空方法比例 > 40% |
| **三代**：VMP / Java2C | 关键方法变 `native`，对应 so 里只有解释器 | `nm -D lib*.so` 只有 `JNI_OnLoad` + 少量导出 |
| **四代**：白盒 + VMP | 三代特征 + 常量全加密 + 反调试密集 + so 被 OLLVM 处理 | 在上述基础上 `strings` 几乎无明文 |

```bash
# 二代判据：空方法比例
baksmali d classes.dex -o smali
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

`ratio > 10%` → 二代；`> 40%` → 典型抽取型壳。

---

## 3. 各家已知代际倾向（仅作先验，必须验证）

| 厂商 | 常见代际 | 备注 |
|---|---|---|
| 360 加固 | 二 / 三 / 四 | 免费版多为二代；企业版可能上 VMP |
| 腾讯乐固 | 二 / 三 | 老版本一代也存在 |
| 爱加密 | 二 / 三 / 四 | 金融类常见四代 |
| 梆梆 | 二 / 三 / 四 | `libDexHelper` 二代经典，高版本上 VMP |
| 百度加固 | 二 | 相对简单 |
| 阿里聚安全 | 二 | `libsgmain` 系列是通信加密，不一定是壳 |
| 娜迦 | 三 / 四 | VMP 出名（`libchaosvmp`） |
| 网易易盾 | 二 / 三 | |
| 顶象 / T 盾 | 三 / 四 | |
| 通付盾 / 几维 | 二 / 三 | 金融、政企 |

> ⚠️ 这张表**不能当判据**。它只告诉你"大概往哪个方向查"，实际必须跑 1.3 + 第 2 节。

---

## 4. 不许踩的坑

- **单点不定罪**：multidex、ProGuard/R8 短名、用了 JNI、`DexClassLoader`、某个通用 so 文件名——任何一条单独出现都**不能**判为加壳。
- **家族命中不代表变体已知**：`known_shell` 且 `variant=unknown` 是正常结果，必须继续查容器与加载路径。
- **`no_shell` 的边界**：只说明本次有界静态扫描**没检出 APK 加载器壳**，不说明 so 里没有 VMP / OLLVM / 加密算法 / 远程下发代码。
- **不许把"没检出 fdex"当成一代**：也可能是容器布局不同或扫描被截断。
- **`libsgmain` 不等于壳**：阿里系 App 普遍带它做通信加密，很多**没加壳**的 App 也有。
- 一棵强特征冲突（两个厂商同时命中最强标记）→ `inconclusive`，不猜。

---

## 5. 完成判据

- [ ] APK SHA-256 已记录，原文件未改
- [ ] 三类信号（结构 / 厂商 / 容器）都跑过，报告里能指到具体证据行
- [ ] `variant` 与 `generation` 分开写，没有用家族名代替代际
- [ ] `routing.next_skill` 指向明确（`android-dex-unpack` / `android-gen2-dex-unpack` / 先查加载器）
- [ ] 若 `no_shell`，已写明"不代表 so 无保护"
- [ ] 命中的厂商不是只靠第 3 节的"倾向表"推断的

## 6. 交给下一步

| detector 结论 | 下一棒 |
|---|---|
| `fdex-overlay` / 二代候选 | `android-gen2-dex-unpack` |
| `stub-loader` / 一代候选 | `android-dex-unpack` |
| `unknown` | 先按本技能 1.3 + 加载器行为取证，再分叉 |
| `no_shell` | 直接进 `android-anti-debug` / `android-ollvm-deobfuscation`（so 层） |

---

## 7. 自研壳 / 注入型壳的识别（实测补充）

商业加固之外还有大量**自研壳**，特征是「拆成多个 so 分工」，厂商表命不中。
下面这套判据来自真样本验证，可直接用于任何 APK。

### 7.1 四件套组合（强信号）

正常 App 不会同时打包下面四类库。四个都在 → 高度可疑：

| 角色 | 文件名常见形态 | 作用 |
|---|---|---|
| **payload** | `lib*_payload.so`、体积最大（数百 KB~MB） | 真业务代码 |
| **injector** | `lib*_injector.so` | 把 payload 注入目标进程 |
| **guard** | `lib*_guard.so`、`lib*guard*.so`、`lib*secur*.so` | 完整性 / 反调试 / 上报 |
| **hook 框架** | `liblsplant.so`、`libdobby.so`、`libsandhook.so`、`libwhale.so`、`libshadowhook.so` | ART inline hook 引擎 |

```bash
# 一条命令看四件套
unzip -l SAMPLE.apk | grep -Eo 'lib/[^/]+/lib[^ ]+\.so' | sed 's#.*/##' | sort -u | \
  grep -Ei 'payload|injector|guard|lsplant|dobby|sandhook|whale|shadowhook'
```

### 7.2 三个必查点

```bash
# 1) APK 里有 hook 框架库 = 它自己就是 Hook 类工具/壳
unzip -l SAMPLE.apk | grep -Ei 'lsplant|dobby|sandhook|whale|shadowhook|bhook'

# 2) payload so 里有 lsplant/dobby/RegisterNatives 之类符号
strings -a lib/arm64-v8a/*payload*.so | \
  grep -Ei 'lsplant|dobby|RegisterNatives|JNI_OnLoad' | sort -u

# 3) JNI 是静态注册还是动态注册
nm -D lib/arm64-v8a/*payload*.so | grep -c ' Java_'   # 0 或极少 → 动态注册
```

### 7.3 类名故意错开（隐藏手段）

实测曾遇到：so 里的 JNI 符号是 `Java_com_<A>_msg_Guard_*`，
但 APK 的 Java 包名是 `com.<B>.msg` —— **两个名字对不上**。

这是有意的：让「so 符号 → Java 类」的静态映射失效。
遇到这种样本：

```
1. 不要按 "符号里的包名" 去 APK 里找类，会找不到
2. 走动态注册路线：找 JNI_OnLoad → RegisterNatives → JNINativeMethod 数组
3. 数组里的第三个字段是函数指针，第一个是**真实方法名**（不含包名）
4. 用方法名回 APK 里 grep，比用包名有效
```

### 7.4 自研壳的代际判定（与商业壳同样适用）

自研壳不一定有 `fdex`/`dexdata0`。代际按**行为**判：

| 现象 | 代际 |
|---|---|
| `classes.dex` 很小（几百 KB 以下）+ 大量 so | 逻辑在 native → 三代（VMP/Java2C）或纯 Hook 工具 |
| dex 完整可反编译，但关键方法都是 `native` | Java2C / VMP |
| dex 里方法体是 `return null` | 二代抽取 |
| dex 熵 > 7.5、只有一个 stub dex | 一代整体加密 |

**重要**：`classes.dex` 小不一定是一代壳。实测遇到过 371KB 的单 dex，
看着像一代，其实是**业务全在 native 的 Hook 工具** —— 这类没有「脱壳」可言，
要做的是 native 逆向（`06`/`07` 章）。

### 7.5 完成判据（本节补充）

- [ ] 已确认是「商业加固」还是「自研壳」（厂商表命不中 ≠ 没壳）
- [ ] 四件套（payload/injector/guard/hook框架）逐个核对过
- [ ] 若 so 里符号包名与 APK 包名不一致，已走动态注册路线
- [ ] 已确认「业务在 dex 还是在 native」，这决定后面走 `03/05` 还是 `06/07`
- [ ] 没有因为 dex 小就武断判「一代壳」
