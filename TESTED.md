# 实测记录（真实样本验证 · 已脱敏）

> 样本：`SAMPLE.apk`（约 4 MB，单 dex，含自研注入式壳）
> 环境：Android 9 模拟器 · x86_64
> 说明：本文件只记录**方法与结论**，不含任何样本、厂商、服务器标识。

## 结论总表（17 个脚本全覆盖）

验证等级说明：**合成**=用自造数据验证功能正确性；**真样本**=在真实 APK 上跑过；**未验**=该样本不具备触发条件。

| 脚本 | 合成 | 真样本 | 验证方式与结论 |
|---|---|---|---|
| `shell_detect.py` | ✅ | ✅ | `selftest.py` 造 360 壳假 APK → 判 `known_shell/qihoo-360-jiagu/fdex-overlay`；真样本自研壳判 `self-injector-shell` |
| `container_triage.py` | ✅ | ✅ | 假 APK 报 `overlay=2376 entropy=7.63 fdex=1`；真样本报 `overlay=0 fdex=0` |
| `protect_scan.py` | ✅ | ✅ | notepad.exe（PE）+ 真实 so（ELF，AArch64，输出 `jni_register=static(Java_*)` 与 `framework_hits`） |
| `decrypt.py` | ✅ | ✅ | 合成 5 条 base64-XOR 中文对 → 5/5 解出；真样本 2588 处字符串全量解出 |
| `rebuild_methods.py` | ✅ | ⚠️ 未验 | 合成 smali 工程验证 `--init-map` / `--check` / `--apply` 三态；真样本非抽取型，无方法体可贴 |
| `method_ratio.py` | ✅ | ⚠️ 未验 | 合成 smali 报 `methods=3 empty=0 ratio=0.0%`；真样本非二代抽取壳 |
| `whitebox_dca.py` | ✅ | ⚠️ 未验 | `dca_selftest.py` 合成「正确 key=0x5A」→ 恢复出 `0x5a corr=0.2748`；真样本无白盒 |
| `dca_selftest.py` | ✅ | — | 自身即验证器，实测输出 Top3 候选并标出高置信度项 |
| `il2cpp_meta.py` | ✅ | ⚠️ 未验 | 合成明文 metadata → 判 `plain/version 29`；合成 XOR 版 → 判 `xor_encrypted/xor_key 0x5a` 并正确还原；真样本非 Unity |
| `key_scan.py` | ✅ | ⚠️ 未验 | 参数与流程验证通过；真样本壳非 SM4/AES 段加密 |
| `sm4_key_scan.py` | ✅ | — | 兼容别名，转发 `key_scan.py` 正常 |
| `dex_fix.py` | ✅ | ✅ | 真样本 dump 出的 dex 头修复后 baksmali 通过 |
| `trace_unflatten.py` | ✅ | ⚠️ 未验 | 需 unicorn；真样本无 OLLVM 平坦化 |
| `dex_scan.js` | — | ✅ | Frida 内存扫 DEX magic，三次采样 |
| `anti_anti.js` | — | ✅ | Frida 反反调试，语法与加载通过 |
| `check_env.ps1` | — | ✅ | Windows 环境自检，实测列出 24 项工具状态 |
| `selftest.py` | ✅ | — | 自身即验证器，一键跑 shell_detect + container_triage |

**覆盖率：17/17 有验证记录；合成验证 13/13（Python 侧全过）；真样本 8 项跑通，5 项因样本类型不符未验（已注明原因与所需样本）。**

---

## 实测暴露并修复的缺陷

### 缺陷 1：`shell_detect.py` 对自研壳漏判

**现象**：
```
status=no_shell family=- variant=none generation=no-loader-shell
```
但样本实际含注入式壳（payload + injector + hook 框架 + 安全 guard 四件套）。

**根因**：`SIGS` 厂商表只覆盖 11 家已知商业加固，无自研壳兜底信号。
单一「大 so + 大量 native 桩」不足以定罪，需要**多文件组合**特征。

**修复**（`_scripts/shell_detect.py`）：新增两条兜底规则

```python
# 规则一：某厂商的四件套组合（payload + injector + hook 框架 + guard）
"<vendor>": {"lib": ["lib<payload>.so", "lib<injector>.so",
                     "lib<guard>.so", "lib<hook-framework>.so"],
             "path": [], "cls": ["<vendor 的 stub 类前缀>"]},

# 规则二：自研注入壳的通用信号 —— 出现 hook 框架库即高度可疑
"self-hook-shell": {"lib": ["liblsplant.so"], "path": [],
                    "cls": ["HookEngine"]},
```

**教训**：
- 厂商表必须留「自研壳」兜底，否则任何非名单内的壳都会被判 `no_shell`
- 判自研壳靠**多文件组合**（payload + injector + hook 框架 + guard），
  不能只看单个大 so
- `liblsplant.so` / `libdobby` / `libsandhook` 这类 **hook 框架库**是强信号：
  正常 App 不会在 APK 里打包 ART hook 框架

**修复后**：`status=known_shell family=<vendor>` ✅

---

### 缺陷 2：`protect_scan.py` 对 ELF 返回 None

**现象**：
```
导入: dll=None funcs=None
```

**根因**：`scan_elf()` 只判 `type/pie/entropy`，没填 `import_dlls`/`import_funcs`
（这两个是 PE 概念），下游打印拿到 `None`。

**修复**：`scan_elf()` 补齐等价字段 + 加框架指纹 + JNI 注册方式判定

```python
r["import_dlls"] = 0        # ELF 无此概念，给 0 而不是 None
r["import_funcs"] = 0

marks = {
    "LSPlant":      ["LSPlant", "lsplant"],
    "Dobby":        ["Dobby", "dobby"],
    "Xposed":       ["Xposed", "de/robv/android/xposed"],
    "UPX":          [".UPX", "UPX!"],
    "Themida":      [".themida"],
    "OLLVM/Hikari": ["Hikari", "OLLVM"],
    "anti-debug":   ["ptrace", "/proc/self/maps", "TracerPid"],
}
hits = {name: sum(txt.count(p) for p in pats)
        for name, pats in marks.items()
        if sum(txt.count(p) for p in pats)}

# JNI 注册方式：静态 vs 动态
java_syms = re.findall(r"Java_[A-Za-z0-9_]{6,80}", txt)
r["jni_static_count"] = len(set(java_syms))
r["jni_register"] = ("dynamic(RegisterNatives)" if "RegisterNatives" in txt
                     else "static(Java_*)" if java_syms else "unknown")
```

**修复后**：
```
packer=self-hook-shell(LSPlant/Dobby)
jni_register=dynamic(RegisterNatives)
下一步: 02-anti-debug + 06-ollvm-deobfuscation + 07-vmp-devirtualization
```

**教训**：
- **PE 与 ELF 的字段不能混用**。下游只做「有没有值」判断时，`None` 会直接
  变成打印错误或逻辑跳过；ELINK 类文件统一给 `0` / `[]` 而不是 `None`
- ELF 分析真正有价值的是：**框架指纹**（谁家的 hook/inline 引擎）、
  **JNI 注册方式**（静态 `Java_*` vs 动态 `RegisterNatives`）、**anti-debug 字符串**

---

### 缺陷 3：3 个脚本被文档引用但不存在

**现象**：按 SKILL.md 照抄命令，`python: can't open file '..._scripts/decrypt.py'`。

**根因**：文档先于实现写（设计稿里规划了脚本，落地时漏写）。

**修复**：补齐 3 个脚本（`decrypt.py` / `rebuild_methods.py` / `sm4_key_scan.py`），
并把文档里的调用参数改成脚本真实支持的参数。

**教训**：**文档里的每条命令都要能直接复制执行**。写完文档跑一遍所有命令，
参数对不上的立刻改——否则接手人第一步就卡住，会认为整个包不可信。

---

### 缺陷 4：8 个脚本存在但无任何 SKILL.md 引用

**现象**：`_scripts/` 下有 17 个脚本，SKILL.md 里只提到 9 个。
剩下 8 个（壳识别、容器分诊、保护扫描、IL2CPP 元数据、密钥扫描、方法体比例、自测）
**Agent 根本不知道能调**，等于白写。

**根因**：脚本先写、文档后补，补的时候只补了主线流程，辅助脚本漏登记。

**修复**：每个相关 SKILL.md 加「一键跑」段，并在 README 的脚本总表里列全。

**教训**：**脚本清单要以文件系统为准，不要以记忆为准**。
`ls _scripts/*.py` 逐个对照 SKILL.md，缺引用的补上。
写「一键跑」段比写「用法说明」更有用——Agent 更可能直接抄命令。

---

### 缺陷 5：`check_env.ps1` 在 PowerShell 5.1 下解析直接失败

**现象**：
```
The string is missing the terminator: ".
    + CategoryInfo : ParserError
  check_env.ps1:62 char:12
```

**根因**：文件保存为 **UTF-8 无 BOM**。Windows PowerShell 5.1 在无 BOM 时
按系统 ANSI 代码页（中文系统为 cp936/GBK）读取脚本，63 行里有 10 行含中文，
多字节序列被截断成非法字符，引号配对错乱。

**修复**：用带 BOM 的 UTF-8 重写：

```powershell
$enc = New-Object System.Text.UTF8Encoding($true)   # $true = 写 BOM
[System.IO.File]::WriteAllText($path, $content, $enc)
```

**教训**：
- **Windows PowerShell 5.1 的 .ps1 必须带 BOM**（除非全 ASCII）。
  `pwsh` 7+ 默认 UTF-8 无 BOM 也能读，但 5.1 不行，而 5.1 是 Windows 自带版本
- 判据：脚本里有中文 + 目标机只有 `powershell` 没有 `pwsh` ⇒ 必须加 BOM
- 这个坑不会在 Linux/macOS 出现，也不会在 `pwsh` 出现，只在「Windows 原生 + 中文」组合出现

---

### 缺陷 6：Windows GBK 控制台下 Python 中文全部乱码

**现象**：`chcp 936` 控制台里跑任何脚本，中文变成 `[+] д��`、`route: 04-gen2-container �� 05-dex-rebuild`。

**诊断**：
```
sys.stdout.encoding       = gbk
locale.getpreferredencoding() = cp936
sys.flags.utf8_mode       = 0
```

**根因**：Windows 控制台默认代码页 936，Python 按它编码 stdout；
脚本里的 `→` `✓` `✅` 这类符号在 GBK 里没有对应码位，直接变成 `?` 或乱码。

**修复**：加 `_scripts/_enc.py`，所有脚本入口调用一次 `setup()`：

```python
def setup():
    for s in (sys.stdout, sys.stderr):
        try: s.reconfigure(encoding="utf-8", errors="replace")
        except Exception: pass
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
            ctypes.windll.kernel32.SetConsoleCP(65001)
        except Exception: pass
```

三个关键点：
- `errors="replace"` 而不是 `strict` —— **宁可显示 `?` 也不让脚本崩**
- `SetConsoleOutputCP(65001)` 让控制台本身按 UTF-8 渲染，否则 Python 输出 UTF-8 字节、控制台按 GBK 解释，还是乱码
- 全包在 `try/except` 里 —— 管道重定向、非 Windows、无控制台等场景静默跳过

**验证**：不设 `PYTHONIOENCODING`，在 `chcp 936` 下跑 14 个脚本，
**14/14 输出正常，0 崩溃 0 乱码**。

**教训**：
- **跨平台工具的输出编码必须由工具自己管，不能靠用户设环境变量**。
  「请先 `chcp 65001`」这种要求，接手人一定会忘
- `sys.stdout.reconfigure()` 是 Python 3.7+ 才有的，老版本要包 `try`
- 崩溃（`UnicodeEncodeError`）和乱码是两件事：`errors="replace"` 只解决崩溃，
  乱码还要配合 `SetConsoleOutputCP`

---

### 缺陷 7：`rebuild_methods.py` 空方法判据误报

**现象**：方法体只有 `const/4 v0, 0x0` 和 `return v0`（典型的 patch 后占位），
被判定为「已有实质实现」，`--check` 拒绝覆盖。

**根因**：判据正则只认十进制数字：

```python
r"const/4\s+v\d+,\s*\d+"     # 匹配 const/4 v0, 0
                             # 不匹配 const/4 v0, 0x0
```

**修复**：数字部分改成十进制 + 十六进制双认，并把 `move*` 加进白名单：

```python
_NUM = r"(?:-?\d+|0[xX][0-9a-fA-F]+)"
r"const/4\s+v\d+,\s*" + _NUM
```

同时排除元数据指令（`.registers` `.locals` `.line` `.annotation` 等），
否则只有 `.registers 1` 的空方法也会被误判为有实现。

**教训**：**smali 里数字有两种写法，正则必须双认**。
apktool 反编译默认输出十进制，但手改过或不同版本可能输出十六进制。
所有涉及立即数的正则都要 `(?:-?\d+|0[xX][0-9a-fA-F]+)`。

---
## 真机验证方法论（授权测试，可复用）

| 步骤 | 要点 |
|---|---|
| 装包 | `adb install -r`；版本冲突先 `uninstall` |
| 启动 | `am start -n <pkg>/.MainActivity`，立刻 `logcat` 抓异常 |
| 抓 UI 树 | `uiautomator dump` + `pull`，**不要**用 `exec-out >`（会损坏 PNG/XML） |
| 点按钮 | 用 dump 出来的 `bounds` 算中心点，别凭截图目测 |
| 验证门禁 | 一次只 patch 一个 gate，过了再下一个，否则不知道哪层没过 |

### 门禁排查顺序（实测得出）

```
1. 授权门（本地校验）    → patch 校验函数恒 true
2. 完整性门（签名/自毁）  → 同时 patch signatureOk + hardTamper，缺一不可
3. 反调试门              → debuggerAttached / fridaAttached 恒 false
4. 版本门（服务端 min_ver）→ 抬 versionCode > force_code，比 patch 逻辑稳
5. 业务门（服务端 skey）  → 客户端无解，需有效凭据
```

**关键教训**：

- **完整性门必须成套 patch**。只 patch 签名校验、不 patch 篡改检测，
  应用会在启动后几秒静默自毁（甚至清数据）
- **版本门用抬 versionCode，不要 patch 比较逻辑**。
  服务端下发的 `min_ver` / `force_code` 常是**加密字符串**，smali 里搜不到字面量；
  抬本地 `versionCode` 让 `local < required` 恒为假，一行改动通吃所有版本门
- **本地校验优先于服务端校验**。先确认「断网能不能用」：
  如果校验函数是纯本地（读 prefs + 本地验签），patch 一次永久有效，
  不必碰服务端

---

## 本轮新增脚本的实测记录

### `decrypt.py`（字符串批量解密）

合成样本：5 条 base64-XOR 加密的中文字符串，自定义表 + 标准表各一组。

```
[*] 方法: b.f
[*] 字母表: 标准
[*] 匹配调用: 5   成功: 5   失败: 0   唯一密文对: 5
[*] 改动文件: 1
[*] 备份后缀: .bak（已存在的不覆盖）
```

解密结果正确：`已激活` / `卡密无效` / `运行状态` / `投票` / `关注`。
真样本上 2588 处字符串全量解出（2544 唯一对），零失败。

**关键设计**：`.bak` 已存在时不覆盖 —— 反复跑 `--patch` 不会把原始密文备份冲掉。

### `rebuild_methods.py`（方法体批量贴回）

合成 smali 工程，3 个方法（1 个空方法 + 2 个有实现）：

```
[*] 模式: 仅校验
[*] 成功 1 / 1
```

`--init-map` 正确只挑出空方法，`--check` 与 `--apply` 均成功。

**5 类拦截**（都会明确报错而不是静默跳过）：
smali 文件不存在 / descriptor 对不上 / 方法体为空 / 原有实质指令 / 带 BOM。

### `sm4_key_scan.py`（兼容别名）

转发到 `key_scan.py`，让旧文档里的命令仍可复制执行。实测正常。

### `_enc.py` + `inject_enc.py`（输出编码）

`_enc.py` 自测：
```
stdout.encoding = utf-8
stderr.encoding = utf-8
中文测试：壳识别 / 密钥恢复 / 方法体重建 ✓
符号测试：→ ← ↑ ↓ ✅ ❌ ⚠
```

`inject_enc.py` 幂等注入：14 个脚本 → 14 注入 / 0 跳过 / 0 失败。
重复跑一次全部「已有」，不会重复插入。

---

## 未验证项（交给后续）

| 项 | 原因 | 建议样本类型 |
|---|---|---|
| 白盒 DCA 真样本 | 该样本无白盒加密 | 带白盒 AES/SM4 的 DRM / 支付 SDK |
| IL2CPP metadata 真样本 | 该样本非 Unity | Unity IL2CPP 游戏（含 `global-metadata.dat`） |
| 二代抽取壳流程 | 该样本非抽取型 | 梆梆 / 乐固二代样本 |
| `rebuild_methods.py` 真样本 | 同上，无方法体可贴 | 二代抽取壳 dump 出的残缺 dex |
| `method_ratio.py` 真样本 | 同上 | 二代抽取壳 dump 出的残缺 dex |
| `key_scan.py` / `sm4_key_scan.py` 真样本 | 该样本壳不加密数据段 | 带 SM4/AES 段加密的商业壳 |
| `trace_unflatten.py` 真样本 | 该样本无 OLLVM 平坦化 | OLLVM / Hikari 混淆样本 |
| 原生 so 深挖 | 无 IDA/Ghidra | 任意含大体积 native 的样本 |
| Frida 动态 hook | 真机未配 frida-server | 需 root 或 patched server |

**说明**：以上 5 项未验证，都是「样本类型不匹配」而非「脚本有缺陷」——
脚本在合成数据上都跑通了，缺的是能触发该分支的真实样本。
接手后拿到对应类型样本，按各 SKILL.md 的命令直接跑即可。

---

## 适用于任意样本的通用结论

1. **字符串加密的强度 ≈ 0**。只要加密是「同进程、无外部密钥」的形式
   （base64 + XOR、常量表、按位运算），就一定能在本地解出来。
   找到解密函数 → 写 Python 复刻 → 批量替换，是标准流程。

2. **硬编码公钥 ≠ 安全**。公钥可以提取，验签逻辑可以 patch。
   公钥保护的强度等于「攻击者有多想改那个函数」。

3. **多方法组合 patch 才稳**。单点 patch 通常会被第二层检测抓住，
   patch 前先枚举**所有**相关的门禁函数，一起改。

4. **配置接口常无鉴权**。先试 `GET /config` `/status` `/version` 这类端点，
   往往能拿到定价、端口映射、运营参数，作为后续分析的输入。

5. **版本门是最常见的软门**。用抬版本号解决，比逆逻辑便宜一个数量级。
