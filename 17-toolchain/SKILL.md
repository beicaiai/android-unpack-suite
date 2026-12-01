---
name: android-toolchain
description: 中文触发：工具链、环境搭建、jadx、apktool、baksmali、Frida、objection、IDA、Ghidra、unidbg、Il2CppDumper、ruby、安装、版本、Windows 配置 ｜ Android 逆向工具链搭建与排错：必装清单、版本要求、安装命令、常见报错对照、Windows 特有问题（路径中文、编码、PowerShell 差异）。新机器第一件事。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [工具链, 环境搭建, jadx, apktool, baksmali, Frida, objection, IDA, Ghidra, unidbg, Il2CppDumper, 安装, 版本]
---
# Android 逆向工具链

> 新机器第一步。**装不齐不要开工**——中途缺工具比一开始就补代价大得多。

## 何时使用

- 新机器/新环境准备开始 Android 逆向
- 工具报错但不知道是版本问题还是缺依赖
- Windows 上路径/编码出问题
- 需要确认某工具能不能用（版本对齐）

---

## 1. 必装清单

### 1.1 基础（绕不开）

| 工具 | 用途 | 版本要求 | 验证 |
|---|---|---|---|
| **JDK** | jadx/apktool/baksmali 的运行基础 | **17+**（apktool 2.9+ 要 17） | `java -version` |
| **jadx** | DEX → Java 反编译 | 1.4.7+ | `jadx --version` |
| **apktool** | 反编译资源 + smali、重打包 | 2.9.3+ | `apktool --version` |
| **baksmali / smali** | DEX ↔ smali 精确转换 | 3.0.x（dexlib2） | `baksmali --version` |
| **Python** | 所有脚本 | 3.9+ | `python --version` |
| **Android SDK Build-Tools** | aapt/aapt2/zipalign/apksigner | 34+ | `apksigner --version` |
| **adb** | 设备交互 | 随 SDK | `adb version` |

```bash
# Windows 建议用 scoop / choco
scoop install openjdk17 python
scoop install apktool
# jadx：GitHub 下 zip 解压，加进 PATH
# baksmali/smali：GitHub 下 jar
```

### 1.2 动态（Frida 系）

| 工具 | 用途 | 验证 |
|---|---|---|
| **frida-tools** | 客户端（`pip install frida-tools`） | `frida --version` |
| **frida-server** | 设备端（版本必须与客户端**完全一致**） | `adb shell /data/local/tmp/fs --version` |
| **objection** | Frida 封装，一条命令干很多事 | `objection version` |

```bash
# 版本必须一致，否则 attach 失败
pip install frida-tools==16.5.9
# 设备端下同版本 frida-server（对应架构）
adb push frida-server-16.5.9-android-arm64 /data/local/tmp/fs
adb shell "chmod 755 /data/local/tmp/fs && su -c '/data/local/tmp/fs &'"
```

### 1.3 静态（重型）

| 工具 | 用途 | 备注 |
|---|---|---|
| **IDA Pro 8.x / 9.x** | 主力反编译 | 9.x 有 IDALib 无 GUI 批量 |
| **Ghidra 11.x** | 免费替代，可写 Sleigh 处理器 | 自定义 VM 最佳 |
| **radare2 / rizin** | 脚本化、批量 | `r2pm -U` 装插件 |

### 1.4 模拟执行

| 工具 | 用途 | 安装 |
|---|---|---|
| **unidbg** | 跑 so 的 native 函数，免真机免反调试 | clone + maven |
| **Unicorn** | CPU 模拟（解密例程、算法复现） | `pip install unicorn` |
| **Qiling** | 全系统模拟 | `pip install qiling` |
| **angr** | 符号执行 | `pip install angr` |

### 1.5 框架逆向专用

| 工具 | 用途 |
|---|---|
| **Il2CppDumper** | Unity IL2CPP 符号还原（出 dump.cs） |
| **Il2CppInspector** | 更完整，出 C# 伪代码 |
| **Zygisk-Il2CppDumper** | metadata 加密时的运行时 dump |
| **hermes-dec** | React Native Hermes 字节码 |
| **hbctool** | Hermes 字节码 patch |
| **reFlutter** | Flutter patch + 抓包 |
| **Blutter** | Dart AOT snapshot 解析 |

### 1.6 审计/辅助

| 工具 | 用途 |
|---|---|
| **MobSF** | 自动化 APK 审计出报告 |
| **Drozer** | 组件攻击面测试 |
| **DIE（Detect It Easy）** | 壳/编译器识别 |
| **apkid** | APK 专用壳识别 |

---

## 2. 一键自检脚本

```bash
#!/usr/bin/env bash
# 存成 check_env.sh，开新机器先跑这个
set +e
chk() { printf "%-22s" "$1"; if command -v "$2" >/dev/null 2>&1; then
  echo "OK  $($3 2>&1 | head -1)"; else echo "MISS"; fi; }

chk "java"        java        "java -version"
chk "python"      python      "python --version"
chk "jadx"        jadx        "jadx --version"
chk "apktool"     apktool     "apktool --version"
chk "baksmali"    baksmali    "baksmali --version"
chk "adb"         adb         "adb version"
chk "frida"       frida       "frida --version"
chk "objection"   objection   "objection version"
chk "zipalign"    zipalign    "zipalign -h"
chk "apksigner"   apksigner   "apksigner --version"

echo "--- Python 包 ---"
python - <<'PY'
mods = ["frida", "unicorn", "angr", "capstone", "keystone", "pefile",
        "pycryptodome", "gmssl", "lief", "androguard"]
for m in mods:
    try:
        __import__(m if m != "pycryptodome" else "Crypto")
        print(f"{m:16} OK")
    except ImportError:
        print(f"{m:16} MISS")
PY

echo "--- 设备 ---"
adb devices
```

PowerShell 版见 `_scripts/check_env.ps1`。

---

## 3. 常见报错对照

| 报错 | 原因 | 解法 |
|---|---|---|
| `apktool: Unsupported major.minor version` | JDK 版本低于 apktool 要求 | 升 JDK 17+ |
| `jadx 反编译卡死/内存溢出` | 大 dex + 默认堆不够 | 改 `JAVA_OPTS=-Xmx4g`，或 `jadx --no-res` |
| `frida: unable to connect to remote frida-server` | 客户端/服务端版本不一致 | 两边版本对齐 |
| `frida: Failed to spawn: unable to find process` | 包名错 / 被壳检测杀 | 先 `frida-ps -Ua` 确认包名 |
| `apktool b` 报 `res/values` 错误 | 资源被混淆/加密 | 只换 dex 路线（见 13） |
| `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | 没签名 | apksigner 签 |
| `zipalign` 之后签名失效 | 顺序反了 | 先 align 再 sign |
| `baksmali: invalid instruction` | dex 段边界错/解密不全 | 回 04 核对段长 |
| Windows 路径含中文导致工具崩 | 老工具不认 UTF-8 路径 | 挪到 `C:\work\` |
| PowerShell 里 `python - <<EOF` 失败 | PS 不支持 bash heredoc | 写成 .py 文件再执行 |

---

## 4. Windows 特有问题

```powershell
# 1) 控制台编码（中文乱码 / print 崩）
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

# 2) Powershell 不支持 bash heredoc
#    错误：python - <<'PY' ... PY
#    正确：把脚本写成 .py 文件再 python xxx.py

# 3) 路径空格（本工作区就是 "D:\deepseek harness\渗透"）
#    命令里一律加引号

# 4) 长路径限制
#    注册表开启 LongPathsEnabled，或把工程放浅目录

# 5) adb 被占用
adb kill-server; adb start-server
```

---

## 5. 版本对齐矩阵（踩过的坑）

| 组合 | 结果 |
|---|---|
| jadx 1.5 + JDK 8 | ❌ 起不来，要 11+ |
| apktool 2.9 + JDK 8 | ❌ 要 17 |
| frida 16.x 客户端 + 15.x server | ❌ attach 失败 |
| baksmali 3.0 + dexlib2 2.x | ❌ NoSuchMethod |
| Unicorn 2.x + 老脚本用 1.x API | ❌ `UC_HOOK_CODE` 常量变了 |
| Il2CppDumper 6.x + Unity 2022 的 metadata | ⚠️ 部分版本要 7.x |

---

## 6. 完成判据

- [ ] 自检脚本全绿（或明确知道哪项缺、影响什么）
- [ ] frida 客户端与设备端版本一致
- [ ] JDK 版本满足 apktool 要求
- [ ] `adb devices` 能看到设备
- [ ] Python 关键包（frida/unicorn/capstone）已装
- [ ] 知道本机路径有没有中文/空格隐患
