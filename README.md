# Android 逆向 / 加壳对抗总包

<p>
  <img alt="skills" src="https://img.shields.io/badge/skills-20-blue">
  <img alt="scripts" src="https://img.shields.io/badge/scripts-19-green">
  <img alt="platforms" src="https://img.shields.io/badge/platforms-dsh%20%7C%20claude%20%7C%20codex%20%7C%20cursor%20%7C%20gemini-lightgrey">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-orange">
</p>

一套装到任意 AI Agent 就能用的 **Android / 原生二进制逆向对抗** 技能包。

不是教程，是给 Agent 执行时读的操作手册——每个技能都写成「判据 → 命令 → 完成标准」的可执行形态。

作者 **BeiCai** ｜ MIT License

一套面向 **Android / 原生二进制逆向对抗** 的工程化技能包。不是教程，是给 AI Agent 执行时读的操作手册——每个技能都写成「判据 → 命令 → 完成标准」的可执行形态。

---

## 它解决什么问题

逆向带保护的 App 时，卡点从来不是"不会用 jadx"，而是：

- 判不出这是什么壳、第几代、该走哪条路
- 反调试一层层杀掉进程，不知道是哪条检测触发的
- 二代抽取壳 dump 出来的 dex 方法体是空的，不知道怎么回填
- so 层被 OLLVM 平坦化，F5 出来全是巨型 switch
- 改完 smali 重打包，装上就闪退或几秒后自毁
- 字符串全加密，一个都读不到

这套包把这六类卡点拆成可执行的判定树和脚本。

---

## 一分钟装上

```bash
python install.py                # 自动探测平台并安装
python install.py --list         # 查看探测到哪些平台
python install.py --target dsh   # 只装 dsh
python install.py --dir ./skills # 装到指定目录
python install.py --verify       # 校验本包（20 个技能，问题应为 0）
python install.py --uninstall    # 卸载
```

支持平台：`dsh` / `claude` / `codex` / `cursor` / `gemini` / `windsurf` / `cline`，或任意目录。

**装完重启会话**，技能才会被重新扫描。

---

## 完整地图

```
新机器
 └─ 17 android-toolchain        装工具 + 自检 + 报错对照（先做这个）
      │
目标 APK
 ├─ 15 android-apk-structure    DEX 头/smali/ARSC/ELF/JNI 结构（判读地基）
 ├─ 01 android-shell-detect     判壳家族 + 代际 + 容器变体
 ├─ 19 android-shell-profiles   16 家厂商逐家档案（判出来之后查这里）
 ├─ 18 android-unpack-routing   选哪个脱壳工具 + 失败排查
 │    ├─ stub-loader  → 03 android-dex-unpack
 │    └─ fdex-overlay → 04 android-gen2-dex-unpack → 05 android-dex-rebuild
 │
 ├─ 02 android-anti-debug       反调试/反Hook/反模拟器（随时可插）
 ├─ 14 android-frida-tactics    Frida 脚本弹药库（抓密钥/抓包/hook）
 │
 ├─ 06 android-ollvm-deobfuscation   so 被平坦化/BCF/MBA
 ├─ 07 android-vmp-devirtualization  VMP 判据+去虚拟化+自定义VM
 ├─ 08 whitebox-cryptanalysis        白盒 DCA/DFA/BGE
 │
 ├─ 12 native-framework-reverse Flutter/RN/Unity（逻辑不在 dex）
 ├─ 13 android-repack-sign      重打包+签名+校验绕过
 └─ 16 android-apk-audit        APK 安全审计（组件/存储/网络/MASVS）
```

### 按场景直达

| 你要做什么 | 读哪个 |
|---|---|
| 新机器开工 | `17 android-toolchain` |
| 不知道文件是什么 | `00 re-methodology` |
| APK 有没有加壳 / 第几代 | `01 android-shell-detect` |
| 判出厂商了，想查细节 | `19 android-shell-profiles` |
| 该用 frida-dexdump 还是 FART | `18 android-unpack-routing` |
| 一代壳，要 dump dex | `03 android-dex-unpack` |
| 二代壳，fdex 容器 | `04 android-gen2-dex-unpack` |
| 方法体空的，要回填 | `05 android-dex-rebuild` |
| 进程被反调试杀掉 | `02 android-anti-debug` |
| 要 hook 抓密钥 / 抓包 | `14 android-frida-tactics` |
| so 反编译出来看不懂 | `06 android-ollvm-deobfuscation` |
| 怀疑 VMP / Java2C | `07 android-vmp-devirtualization` |
| 白盒 AES / SM4 | `08 whitebox-cryptanalysis` |
| 逻辑不在 dex 里 | `12 native-framework-reverse` |
| 改完装不上 / 闪退 | `13 android-repack-sign` |
| 做安全审计 / MASVS | `16 android-apk-audit` |

---

## 20 个技能

| # | 目录 | 技能名 | 一句话 |
|---|---|---|---|
| 00 | `00-methodology` | `re-methodology` | 逆向总纲：侦察→静态→动态→文档四阶段 |
| 01 | `01-shell-detect` | `android-shell-detect` | 判壳、判代际、判厂商（含自研注入型壳） |
| 02 | `02-anti-debug` | `android-anti-debug` | 反调试矩阵 + 按崩溃阶段反查检测类型 |
| 03 | `03-dex-dump` | `android-dex-unpack` | 一代壳内存 dump 与工具选型 |
| 04 | `04-gen2-container` | `android-gen2-dex-unpack` | 二代抽取壳容器解析、密钥扫描 |
| 05 | `05-dex-rebuild` | `android-dex-rebuild` | 方法体映射回填、code_off 重建 |
| 06 | `06-ollvm-deobfuscation` | `android-ollvm-deobfuscation` | BCF/MBA/平坦化还原、不透明谓词判定 |
| 07 | `07-vmp-devirtualization` | `android-vmp-devirtualization` | VMP 判据、opcode 恢复、去虚拟化 |
| 08 | `08-whitebox-crypto` | `whitebox-cryptanalysis` | 白盒表提取、DCA/DFA/BGE 攻击 |
| 09 | `09-packed-pe-unpack` | `packed-pe-unpack` | UPX 与改造头脱壳（PE/ELF 通用） |
| 10 | `10-binary-protection-bypass` | `binary-protection-bypass` | checksec→绕过方案决策树 |
| 11 | `11-dotnet-reverse` | `dotnet-reverse` | .NET 反编译、de4dot、IL 层定位 |
| 12 | `12-native-frameworks` | `native-framework-reverse` | Flutter/RN/Unity IL2CPP 逆向 |
| 13 | `13-repack-sign` | `android-repack-sign` | 重打包、签名、多层门禁排查 |
| 14 | `14-frida-tactics` | `android-frida-tactics` | 40+ 可直接改目标名用的 hook 模板 |
| 15 | `15-apk-structure` | `android-apk-structure` | DEX/ARSC/ELF 格式与字符串批量解密 |
| 16 | `16-apk-audit` | `android-apk-audit` | Manifest 审计、组件、存储、MASVS |
| 17 | `17-toolchain` | `android-toolchain` | 工具链搭建、版本要求、Windows 坑 |
| 18 | `18-unpack-routing` | `android-unpack-routing` | 脱壳路线总决策表 |
| 19 | `19-shell-profiles` | `android-shell-profiles` | 16 家加固厂商逐家档案 |

---

## 19 个脚本（17 可用 + 2 基础设施）

### 判定与扫描

| 脚本 | 用途 |
|---|---|
| `shell_detect.py` | 判壳家族 / 代际 / 容器变体，注入型壳也能识别 |
| `container_triage.py` | fdex 容器分段 triage，找加密段 |
| `protect_scan.py` | ELF 保护面总览：熵、框架指纹、JNI 注册方式 |
| `key_scan.py` | 盲扫 16 字节密钥候选（SM4/AES），命中 dex magic 即成立 |
| `sm4_key_scan.py` | `key_scan.py` 的兼容别名 |
| `method_ratio.py` | 统计方法体完整率，判断抽取程度 |
| `il2cpp_meta.py` | IL2CPP metadata 明文/XOR/损坏三态判定 |

### 还原与重建

| 脚本 | 用途 |
|---|---|
| `decrypt.py` | 字符串批量解密（base64 XOR 形态，支持自定义表） |
| `rebuild_methods.py` | 方法体按 descriptor 批量贴回，5 类错误拦截 |
| `dex_fix.py` | DEX 头 checksum / signature 修复与自检 |
| `trace_unflatten.py` | Unicorn 采样辅助砍平坦化垃圾块 |
| `whitebox_dca.py` | 白盒 DCA 相关性分析，找出候选密钥字节 |
| `dca_selftest.py` | DCA 先验自测：确认脚本本身没写错 |

### Frida / 动态

| 脚本 | 用途 |
|---|---|
| `anti_anti.js` | 反反调试通用 hook 集 |
| `dex_scan.js` | 运行时枚举 ClassLoader 与已加载 DEX |

### 环境

| 脚本 | 用途 |
|---|---|
| `check_env.ps1` | Windows 环境自检（24 项工具状态） |
| `selftest.py` | 全包自测：伪造样本跑通主流程 |

### 基础设施

| 脚本 | 用途 |
|---|---|
| `_enc.py` | 输出编码引导：Windows GBK 控制台强制 UTF-8，永不乱码 |
| `inject_enc.py` | 幂等注入引导块到其它脚本 |

**自测三条命令**：

```bash
python _scripts/selftest.py        # 伪造 APK 跑判壳全流程
python _scripts/dca_selftest.py    # 合成 trace 验证 DCA 正确性
python _scripts/decrypt.py --help   # 各脚本 --help 看用法
```

---

## Windows 环境注意

这套包在 Windows 上踩过两个真坑，已内置修复：

1. **GBK 控制台乱码** —— 中文 Windows 的 `chcp 936` 下 Python 输出全是乱码。所有脚本顶部注入了 `_enc.setup()`，强制 UTF-8 输出 + `SetConsoleOutputCP(65001)`，失败静默跳过。
2. **PowerShell 5.1 读 UTF-8 无 BOM 文件崩** —— `check_env.ps1` 保存为 **UTF-8 with BOM**，否则 PS 5.1 按 ANSI 解码会报 `The string is missing the terminator`。

另外：本机若无 `pwsh`（PowerShell 7），用 `powershell -ExecutionPolicy Bypass -File check_env.ps1` 调用。

---

## 目录结构

```
android-unpack-suite/
├── 00-methodology/          ~ 19-shell-profiles/    20 个技能目录
│   └── SKILL.md                                     技能正文
├── _scripts/                                        19 个脚本
│   ├── *.py  *.js  *.ps1
│   ├── _enc.py                                      编码引导
│   └── inject_enc.py                                引导注入器
├── install.py                                       安装器
├── README.md
└── TESTED.md                                        实测记录与踩坑
```

---

## 验证状态

| 项目 | 结果 |
|---|---|
| `install.py --verify` | 20 个技能，问题 0 |
| Python 语法 | 17/17 通过 |
| GBK 控制台输出 | 17/17 无乱码 |
| frontmatter 规范 | 20/20 通过 |
| `selftest.py` | 通过（伪造 APK 判定为二代壳） |
| `dca_selftest.py` | 通过（真实密钥 0x5a 被正确识别） |

详见 [TESTED.md](./TESTED.md)。

---

## 使用边界

这套包是**技术工具集**，不含任何具体目标的样本、凭据或数据。适用场景：

- 自有 App 的安全自查与加固评估
- 授权渗透测试中的客户端分析
- CTF / 逆向学习
- 恶意样本分析（防御侧）

使用者自行确认对目标的分析权限。

---

## License

MIT
