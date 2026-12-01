---
name: android-repack-sign
description: 中文触发：重打包、签名、zipalign、apksigner、签名校验绕过、重新签名、安装失败、签名不一致 ｜ 改完 smali / dex 之后的重打包与签名全链路：zipalign 对齐、apksigner 签名、签名校验绕过、常见安装报错对照。含 16KB 页对齐等新要求。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [重打包, 签名, zipalign, apksigner, 签名校验绕过, 安装失败]
---
# 重打包与签名

> 脱壳/改代码之后的最后一步。**改了文件不重签名 = 装不上**；
> 重签名又会**打破原来的签名校验**——这两件事必须一起考虑。

## 何时使用

- 改过 smali / dex / manifest / 资源，要重新出包
- `adb install` 报签名相关错误
- 目标 App 有签名校验，重签名后启动即退出
- 需要保持原签名（二次打包但签名不变）

---

## 1. 标准重打包流程

```bash
# 1.1 反编译（资源 + smali）
apktool d target.apk -o work/ -f

# 1.2 改东西
#     smali: work/smali*/...*.smali
#     manifest: work/AndroidManifest.xml
#     资源: work/res/

# 1.3 回编译
apktool b work/ -o unsigned.apk

# 1.4 对齐（必须先 align 再 sign）
zipalign -f -p 4 unsigned.apk aligned.apk

# 1.5 签名
apksigner sign --ks debug.keystore --ks-pass pass:android \
               --key-pass pass:android --out signed.apk aligned.apk

# 1.6 验证
apksigner verify -v --print-certs signed.apk

# 1.7 安装
adb install -r signed.apk
```

> **顺序不能反**：`zipalign` 之后再 `apksigner`。反了签名会失效。

---

## 2. 只换 dex（不碰资源）的快速路线

比 apktool 往返快得多，也不会破坏资源：

```bash
cp target.apk patched.apk
cd rebuilt_dex && zip -0 ../patched.apk classes.dex classes2.dex
cd .. && zipalign -f -p 4 patched.apk aligned.apk
apksigner sign --ks debug.keystore --out signed.apk aligned.apk
```

注意：

- `zip -0`（不压缩）保持 dex 对齐；某些 ROM 对压缩的 dex 有兼容问题
- 原有的 `META-INF/`（旧签名）会被新签名覆盖，但**残留文件**可能导致校验异常，
  必要时先 `zip -d patched.apk "META-INF/*"`

---

## 3. 16 KB 页对齐（Android 15+ 新要求）

新设备/新 Play 要求 native 库按 16 KB 对齐：

```bash
zipalign -f -P 16 -p 4 unsigned.apk aligned.apk
apksigner sign --out signed.apk aligned.apk
apksigner verify --min-sdk-version 35 signed.apk
```

`-P 16` 把 `.so` 对齐到 16 KB 页边界。老的 `-p 4` 只对 4 KB 有效。

---

## 4. 签名校验绕过

### 4.1 先定位校验点

```bash
# Java 层
grep -rn --include=*.java -E 'getPackageInfo|GET_SIGNATURES|GET_SIGNING_CERTIFICATES|toCharsString|checkSignatures|Signature' out/sources | head -30

# native 层
strings -a lib/arm64-v8a/*.so | grep -Ei 'signature|sign|PackageInfo|checkSign' | head -20
grep -rn 'getPackageInfo\|checkSignatures' out/sources | head
```

### 4.2 Java 层绕过（Frida）

```javascript
Java.perform(function () {
  // 老 API：GET_SIGNATURES
  var PM = Java.use("android.app.ApplicationPackageManager");
  PM.getPackageInfo.overload('java.lang.String', 'int').implementation = function (pkg, flags) {
    var info = this.getPackageInfo(pkg, flags);
    try {
      // 把签名替换成原始签名的字节（从原 APK 的 META-INF 取）
      info.signatures.value = [ORIGINAL_SIGNATURE];
    } catch (e) {}
    return info;
  };
});
```

### 4.3 更稳的做法：**保持原签名**

如果你能**只改 dex 且不改原签名的覆盖范围**，就能绕过一切签名校验：

- APK v2/v3 签名覆盖整个文件 → 改任何字节都会失效
- 只有 **v1（JAR 签名）** 的情况下，改了 dex 后 v1 也失效
- **唯一"保持原签名"的路**：patch 校验函数（返回 true），或把校验逻辑改成不校验

所以实战顺序是：

```
1. 先试 Frida 动态绕过（确认校验在哪一层）
2. 再在 smali/native 里 patch 校验函数 → 静态绕过
3. 最后才考虑"改成原始签名字节"这种取巧
```

### 4.4 常见校验位置

| 层 | 位置 | patch |
|---|---|---|
| Java | `getPackageInfo().signatures` 比对 | 改成 `return true` |
| Java | `checkSignatures` | 改成返回 `PackageManager.SIGNATURE_MATCH` |
| native | `JNI` 里 `GetPackageInfo` 后比对 | 改比较分支 |
| native | so 自身完整性 hash | 改预期 hash 或 patch 校验 |
| 壳内 | 壳启动时的自校验 | 走 `02-anti-debug` 的完整性层 |

---

## 5. 安装报错对照

| 报错 | 原因 | 处理 |
|---|---|---|
| `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | 没签名 | 跑 apksigner |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | 签名与已装版本不同 | 先 `adb uninstall`，或用原签名 |
| `INSTALL_FAILED_VERSION_DOWNGRADE` | 版本号低 | `adb install -r -d` |
| `INSTALL_FAILED_INVALID_APK` | zipalign 顺序错 / dex 损坏 | 重跑 align → sign |
| `INSTALL_FAILED_TEST_ONLY` | manifest 有 `testOnly` | `apksigner` 后 `adb install -t` 或改 manifest |
| `INSTALL_PARSE_FAILED_MANIFEST_MALFORMED` | apktool 回编译 manifest 出错 | 用 aapt2 手工修，或只换 dex 路线 |
| `INSTALL_FAILED_INSUFFICIENT_STORAGE` | 空间不足 | 清理 / `-s` 装到 SD |
| `INSTALL_FAILED_DUPLICATE_PERMISSION` | 权限冲突 | 改包名或卸旧包 |
| `Failure [INSTALL_FAILED_OLDER_SDK]` | minSdk 高于设备 | 降 minSdk |

---

## 6. 签名方案（v1/v2/v3/v4）

```bash
# 查看现有签名方案
apksigner verify -v target.apk

# 指定启用哪些方案（默认全开）
apksigner sign --v1-signing-enabled true --v2-signing-enabled true \
               --v3-signing-enabled true --out signed.apk aligned.apk
```

| 方案 | 覆盖范围 | 备注 |
|---|---|---|
| v1（JAR） | 逐文件 | 老设备兼容；改任一文件即失效 |
| v2 | 整个 APK（分块） | Android 7+ |
| v3 | 含密钥轮换 | Android 9+ |
| v4 | 增量安装 | 需配套 `.idsig` |

**关键**：v2/v3 覆盖整个文件，所以**只要改了字节就必然破坏签名**。
这也是"重打包必然导致签名变化"的根因——绕过签名校验只能走 patch，不能走"保持原签名"。

---

## 7. 完成判据

- [ ] `apksigner verify -v --print-certs` 通过，且证书指纹记录在案
- [ ] `zipalign -c -v 4` 检查通过（16 KB 需求用 `-P 16`）
- [ ] `adb install -r` 成功，App 能启动
- [ ] 若目标有签名校验：已 patch 并说明 patch 位置（文件 + 方法 + 改法）
- [ ] 原始 APK 保留，未就地覆盖
- [ ] 改动清单（改了哪些文件、为什么）有记录

---

## 8. 多层门禁排查（实测方法论）

改包之后真正难的**不是签名，是门禁**。一个 App 常有 4~5 道门叠在一起，
不知道有几道就会反复「改了还是进不去」。

### 8.1 五道门（按排查顺序）

| # | 门 | 现象 | 处理 |
|---|---|---|---|
| 1 | **授权门**（本地校验） | 界面显示未激活 / 卡在登录页 | patch 校验函数恒 true |
| 2 | **完整性门**（签名 / 篡改） | 装上了，启动几秒后静默退出 / 清数据 | **必须成套 patch**，见 8.2 |
| 3 | **反调试门** | 一 attach 就死 | `debuggerAttached` / `fridaAttached` 恒 false |
| 4 | **版本门**（服务端下发） | 弹「强制更新 / 旧版本已停用」 | 抬 `versionCode`，见 8.3 |
| 5 | **业务门**（服务端凭据） | 能进界面，但下单/请求全部失败 | 客户端无解，需有效凭据 |

**一次只过一道门**。同时改多处时如果还进不去，无法判断卡在哪一层。

### 8.2 完整性门必须成套 patch

实测教训：只 patch 签名校验、不 patch 篡改检测 →
应用**启动几秒后静默自毁**（不报错、不弹窗，直接清数据退出）。

必查四个方法（名字各家不同，按行为找）：

```
signatureOk(Context)Z        签名字节比对
debuggerAttached()Z          调试器检测
fridaAttached()Z             Hook 框架检测
hardTamper(Context)String    综合篡改判定（返回空串 = 无篡改）
```

```bash
# 先在 Java 层定位
grep -rn --include=*.java -E 'getPackageInfo|GET_SIGNATURES|toCharsString' out/sources | head
grep -rn --include=*.java -Ei 'isDebuggerConnected|getTracerPid|frida|magisk' out/sources | head
```

**patch 原则**：返回布尔的一律按「对攻击者有利」的方向钉死
（校验类 → true，检测类 → false），返回字符串的给空串。

### 8.3 版本门：抬版本号，不要逆逻辑

实测：服务端下发的 `min_ver` / `force_code` / `force_on` 常是
**加密字符串**，smali 里搜不到字面量，逆逻辑成本高。

**最优解**——直接改包里的版本号：

```yaml
# apktool.yml
versionCode: 9999999      # 原值改大，让 local < required 恒为假
versionName: 1.99.9
```

```bash
# 验证
aapt dump badging out/final.apk | grep versionCode
```

一行改动通吃所有「客户端版本 < 服务端要求」类的门，比 patch 比较逻辑稳得多。

> 服务端若做**服务端侧**版本校验（请求里带 ver 字段），抬本地版本号对
> **在线接口**无效，但对**客户端启动门**有效。两者区分开看。

### 8.4 判断「门是不是纯本地的」

关键问题：**断网能不能过**。

```
方法：开飞行模式 → 启动 → 看能到哪一步

若授权门过了 → 纯本地校验，patch 一次永久有效
若卡在联网校验 → 服务端签发（token/key），客户端无法凭空伪造
```

实测遇到的设计：本地存 `device` + `activated` + `token`，
启动时用**硬编码公钥**验 `device|activated` 的 RSA 签名。
这是纯本地校验 —— 断网可用，patch 验签函数即永久授权。
`/verify` 接口失败只清附加数据，**不会**让本地校验返回 false。

### 8.5 完成判据（本节补充）

- [ ] 已枚举全部门禁函数（不是遇到一个改一个）
- [ ] 完整性门成套 patch（签名 + 调试 + Hook + 篡改，缺一不可）
- [ ] 版本门用抬 versionCode 处理，并区分「客户端门」与「服务端门」
- [ ] 已用飞行模式验证哪道门是纯本地的
- [ ] 每道门单独验证过（一次只改一道，能指到具体哪层挡住的）
- [ ] 业务门的失败已明确记录为「客户端无解，需服务端凭据」
