---
name: native-framework-reverse
description: 中文触发：Flutter 逆向、React Native 逆向、Unity IL2CPP、Cocos、Hermes、libapp.so、Dart AOT、libil2cpp、global-metadata.dat、reFlutter ｜ 跨平台框架 App 的逆向专章：识别框架、各框架的产物结构与突破口、IL2CPP 符号还原、Hermes 字节码、Dart AOT 分析。这类 App 不走 Java 层，前面几章的 DEX 思路会失效。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [Flutter, React Native, Unity, IL2CPP, Hermes, Dart AOT, Cocos]
---
# 跨平台框架 App 逆向（Flutter / RN / Unity）

> **为什么单独一章**：这类 App 的**业务逻辑不在 DEX 里**。
> 你辛苦脱壳拿到 dex，打开一看全是薄薄的壳 + 一个 `libapp.so` / `libil2cpp.so` / `index.android.bundle`。
> 走错方向会浪费一整天——先在这里判框架。

## 何时使用

- 反编译 dex 后业务逻辑稀薄，只有加载器 + 几个 Activity
- `lib/arm64-v8a/` 里有 `libflutter.so` / `libil2cpp.so` / `libhermes.so`
- `assets/` 里有 `index.android.bundle`、`global-metadata.dat`、`assets/bin/Data/`

---

## 1. 框架识别（先做这步）

```bash
unzip -l target.apk | grep -Ei 'libflutter|libapp\.so|libil2cpp|libhermes|index\.android\.bundle|global-metadata|assets/bin/Data|libcocos|libmono' 
unzip -l target.apk | grep -E 'assets/' | head -30
```

| 命中 | 框架 | 业务逻辑在哪 |
|---|---|---|
| `libflutter.so` + `libapp.so` | Flutter | `libapp.so`（Dart AOT） |
| `index.android.bundle` 或 `libhermes.so` | React Native | bundle（JS 或 Hermes 字节码） |
| `libil2cpp.so` + `global-metadata.dat` | Unity IL2CPP | `libil2cpp.so` + metadata |
| `assets/bin/Data/Managed/*.dll` | Unity Mono | .NET dll（走 `11-dotnet-reverse`） |
| `libcocos2djs.so` / `assets/src/*.js` | Cocos Creator | JS |
| `libmono*.so` | Unity Mono（老版本） | dll |

---

## 2. Flutter（Dart AOT）

### 2.1 结构

```
lib/arm64-v8a/libflutter.so   ← Dart 引擎 + 运行时（含 snapshot 解析器）
lib/arm64-v8a/libapp.so       ← 你的业务代码（Dart 编译成 AOT 机器码）
```

**关键认知**：`libapp.so` 是 **Dart AOT 编译的机器码**，不是字节码，不能"反编译回 Dart 源码"。
能做的是**符号与类结构恢复 + 动态 hook**。

### 2.2 静态：恢复类/函数名

```bash
# Dart snapshot 里保留了大量符号（Dart 2.x/3.x 都还在）
strings -a libapp.so | grep -E '^package:|^dart:' | sort -u | head -40
strings -a libapp.so | grep -iE 'api|url|token|key|encrypt' | head -30

# snapshot 版本（决定用哪个工具版本）
strings -a libapp.so | grep -E 'Dart VM version|snapshot' | head
```

工具：

| 工具 | 用途 |
|---|---|
| **reFlutter** | patch `libflutter.so`，导出 snapshot、抓 HTTP（Flutter 不走系统代理，这是关键） |
| **Doldrums / Blutter** | 解析 Dart AOT snapshot，恢复类/方法/偏移 |
| **darter** | 从 libapp.so 提取符号 |
| IDA/Ghidra | 对 `libapp.so` 做常规静态分析（有符号就好办） |

```bash
# Blutter（较新，效果较好）
python3 blutter.py lib/arm64-v8a/ out_dir/
# 产出：反汇编 + 类结构 + 字符串交叉引用
```

### 2.3 动态：hook 与抓包

```javascript
// Flutter 的 SSL 校验在 libflutter.so 里，不在 Java 层
// 找 ssl_verify_peer_cert 的特征（ARM64）
var m = Module.findBaseAddress("libflutter.so");
// 特征码随版本变，先搜再验
Memory.scan(m, Module.findModuleByName("libflutter.so").size, "FF 03 05 D1 FD 7B 0F A9", {
  onMatch: function (addr) {
    Interceptor.replace(addr, new NativeCallback(function () { return 0; }, 'int', []));
    console.log("[+] ssl_verify_peer_cert patched @ " + addr);
  }
});
```

抓包（Flutter 不走系统代理是常态）：

```bash
# 方案 1：reFlutter —— 它会注入代理配置
reflutter target.apk

# 方案 2：透明代理（iptables 重定向）或 VPN 模式抓包（PCAPdroid / mitmproxy TPROXY）

# 方案 3：hook Dart 的 socket 层（需要定位 Dart 的 IO 函数）
```

### 2.4 Flutter 小结

- 能做到：**符号恢复、字符串线索、hook 关键函数、抓包**
- 做不到：**还原成可读 Dart 源码**（AOT 机器码）
- 务实路线：抓包看协议 → 从字符串/符号定位加密函数 → hook 拿明文

---

## 3. React Native

### 3.1 结构

```
assets/index.android.bundle        ← JS（未启用 Hermes）或 Hermes 字节码（启用 Hermes）
lib/arm64-v8a/libhermes.so         ← Hermes 引擎
lib/arm64-v8a/libreact_native*.so
```

判断是不是 Hermes：

```bash
# Hermes 字节码 magic: c6 1f bc 03 c1 03 19 1f
xxd -l 8 assets/index.android.bundle
```

### 3.2 未启用 Hermes（纯 JS）

```bash
# bundle 是可读 JS（可能被压缩）
node -e "console.log(require('fs').readFileSync('index.android.bundle','utf8').length)"
# 格式化后搜 API/密钥
npx prettier --parser babel assets/index.android.bundle > bundle.pretty.js
grep -oE 'https?://[^"'"'"' ]+' bundle.pretty.js | sort -u | head -30
grep -iE 'apiKey|secret|token|encrypt|sign' bundle.pretty.js | head -20
```

### 3.3 启用 Hermes（字节码）

```bash
# hermes-dec：反汇编 + 反编译 HBC
pip install hermes-dec
hermes-dec --disassemble assets/index.android.bundle > out.asm
hermes-dec --decompile assets/index.android.bundle > out.js
```

工具：

| 工具 | 用途 |
|---|---|
| **hermes-dec** | HBC 反汇编/反编译 |
| **hbctool** | 字节码 patch（改逻辑后重打包） |
| **Frida** | hook `callFunctionReturnFlushedQueue` 看 JS 调用 |

### 3.4 RN 的技巧

```javascript
// RN 桥接层：所有 JS→Native 调用都过这里，是抓参数的黄金点
Java.perform(function () {
  var RCB = Java.use("com.facebook.react.bridge.ReactContext");
  // 或 hook MessageQueue 的 enqueueMessage
  var MQ = Java.use("com.facebook.react.bridge.queue.MessageQueueThreadImpl");
  // 具体类名随 RN 版本变，用 objection 先搜
});
```

---

## 4. Unity IL2CPP

### 4.1 结构

```
lib/arm64-v8a/libil2cpp.so          ← C# 编译成 C++ 再编译成机器码
assets/bin/Data/Managed/Metadata/global-metadata.dat   ← 类/方法/字段元数据
```

**关键认知**：IL2CPP 把 C# 变成 **C++ 再编译**，所以没有 IL 可反编译。
但 `global-metadata.dat` 保留**完整的方法名/类名/字段名**——这是最大的突破口。

### 4.2 符号还原（主流工具）

| 工具 | 平台 | 用途 |
|---|---|---|
| **Il2CppDumper** | Win/Linux/mac | 从 `libil2cpp.so` + `global-metadata.dat` 导出 dump.cs + IDA/Ghidra 脚本 |
| **Zygisk-Il2CppDumper** | Android（Zygisk） | 运行时 dump（metadata 被加密时用） |
| **Il2CppInspector** | 跨平台 | 更完整：出 C# 伪代码 |
| **Frida-Il2CppBridge** | 运行时 | 直接调用/枚举 C# 方法 |

```bash
# Il2CppDumper 基本流程
Il2CppDumper.exe libil2cpp.so global-metadata.dat out/
# 产出：dump.cs（所有类与方法签名）、il2cpp.h、ida script
# 把 IDA 脚本跑一遍 → libil2cpp.so 里所有函数都有名字
```

### 4.3 metadata 被加密时

有些游戏/App 把 `global-metadata.dat` 加密（常见于加固 + Unity 组合）：

```
1. 静态看 libil2cpp.so 里谁读这个文件（搜 "global-metadata.dat" 字符串的 xref）
2. 找解密函数（通常在 il2cpp_init 附近）
3. 方案 A：静态复现解密 → 得到明文 metadata → Il2CppDumper
4. 方案 B：运行时用 Zygisk-Il2CppDumper（内存里已是明文）
```

**先用脚本判「明文 / 加密 / 损坏」三态**，不要一上来就假设加密：

```bash
# 侦查：magic（0xFAB11BAF）+ 版本范围 + 表边界三关，落 JSON
python3 _scripts/il2cpp_meta.py global-metadata.dat --json meta.json

# 单字节 XOR 全文件加密：自动恢复密钥并输出明文
python3 _scripts/il2cpp_meta.py global-metadata.dat --decrypt-out meta_plain.dat

# metadata 是明文但不知道密钥从哪来：从 so 里扫候选密钥
python3 _scripts/il2cpp_meta.py libil2cpp.so --scan-key
```

解出 `meta_plain.dat` 后直接喂 Il2CppDumper。

脚本判定三态的依据：

| 状态 | 判据 |
|---|---|
| 明文 | 前 4 字节 = `AF 1B B1 FA`（小端 0xFAB11BAF），版本号在合理区间 |
| XOR 加密 | 单字节 key 爆破能命中 magic，且解出后版本号合法 |
| 损坏 | magic 对但结构字段自相矛盾（文件长 < 头部声明 / 版本号越界） |

三态不能混为一谈——把「损坏」当「加密」去爆破 key，会浪费大量时间还得不到结果。

### 4.4 动态调用 C# 方法

```javascript
// Frida-Il2CppBridge：直接调 C# 方法，绕过 UI
// 常用于：直接调登录函数、直接读加密前的字段
Java.perform(function () {
  // 加载 bridge 后
  // Il2Cpp.perform(function () {
  //   var klass = Il2Cpp.Domain.assembly("Assembly-CSharp").image.class("Game.Login");
  //   var m = klass.method("Encrypt");
  //   console.log(m.invoke("test"));
  // });
});
```

---

## 5. Cocos Creator / 其他

| 框架 | 产物 | 突破口 |
|---|---|---|
| Cocos Creator | `assets/src/*.js` 或 `cocos2d-js-min.js`、`libcocos2djs.so` | JS 直接读；搜 API/密钥 |
| Cocos Lua | `assets/src/*.lua` 或编译后的 luac | luac 反编译 |
| Egret / LayaAir | `assets/` 下 JS | 同 JS |
| 自研脚本引擎 | 私有字节码 | 按 `07` 的自定义 VM 流程 |

---

## 6. 与前面章节的关系

```
拿到 APK
   │
   ├─ 01-shell-detect 判壳 → 脱壳得 dex
   │
   ├─ dex 里业务稀薄？
   │     └─ 本章：判框架 → 走对应分支
   │
   ├─ 框架层拿到 so / bundle 后：
   │     ├─ so 被 OLLVM 混淆 → 06
   │     ├─ so 是 VMP       → 07
   │     ├─ so 有白盒       → 08
   │     └─ .NET dll（Unity Mono） → 11
   │
   └─ 动态（hook / 抓包）→ 02 的反调试要先过
```

---

## 7. 完成判据

- [ ] 框架已判定（有证据：文件路径 + magic / 符号）
- [ ] 业务逻辑载体已定位（`libapp.so` / bundle / `libil2cpp.so`）
- [ ] Flutter：符号或字符串有产出，抓包通路已打通（不是卡在 SSL）
- [ ] RN：bundle 是否 Hermes 已确认，JS 或 HBC 已能读
- [ ] Unity：`dump.cs` 已产出，或说明 metadata 加密并给出处理方案
- [ ] 没有把"dex 里没逻辑"误判成"加固没脱干净"
