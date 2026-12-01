---
name: dotnet-reverse
description: 中文触发：.NET 逆向、dnSpy、de4dot、ConfuserEx、SmartAssembly、Dotfuscator、IL 反编译、C# 反混淆、资源解密 ｜ .NET 程序逆向：识别 .NET 程序集、de4dot 按混淆器去混淆、dnSpy 反编译与调试、IL 层定位 ldstr 与资源解密、多文件程序集处理。补充 Android/PE 之外的托管代码场景。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: reverse
triggers: [.NET, dnSpy, de4dot, ConfuserEx, IL, C#混淆]
---
# .NET 程序逆向（dnSpy / de4dot）

> .NET 与原生二进制是**两个世界**：IL 是高级语言级字节码，反编译质量高得多。
> 但混淆器（ConfuserEx 等）会把 IL 搅乱，所以第一步永远是**去混淆**，不是硬读。

## 何时使用

- `diec` / `file` 显示 `.NET assembly` 或有 `.NET metadata`
- 遇到 ConfuserEx / SmartAssembly / Dotfuscator / Reactor / Babel 混淆
- 需要从 .NET 程序里取算法、密钥、C2 配置、资源
- Android 之外的托管代码逆向

---

## 1. 识别是否 .NET

```bash
diec suspect.exe

# 或手工确认
python3 - <<'PY'
import pefile
pe = pefile.PE("suspect.exe")
d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]      # CLR Runtime Header
print("COM descriptor RVA=0x%x size=%d  → %s"
      % (d.VirtualAddress, d.Size, ".NET 程序集" if d.VirtualAddress else "原生"))
print("节:", [s.Name.decode(errors='replace').rstrip('\x00') for s in pe.sections])
PY
```

.NET 特征：存在 CLR 头、节名常含 `.text` + `#~`/`#Strings` 之类的元数据流、`mscoree.dll` 导入。

---

## 2. 去混淆（先做这步）

```bash
# 自动识别并去混淆
de4dot suspect.exe -o suspect_cleaned.exe

# 指定混淆器（自动识别失败时）
de4dot suspect.exe -p cf   # ConfuserEx
de4dot suspect.exe -p sa   # SmartAssembly
de4dot suspect.exe -p dr   # Dotfuscator
de4dot suspect.exe -p rv   # Reactor
de4dot suspect.exe -p bl   # Babel.NET
de4dot suspect.exe -p ef   # Eazfuscator
de4dot suspect.exe -p mc   # MaxtoCode

# 多文件程序集：放在同目录，对主 exe 跑一次即可
de4dot -f suspect.exe -o out\
```

常见结果：

| 情况 | 说明 |
|---|---|
| 一次跑通，类名恢复可读 | 标准混淆，直接进 dnSpy |
| 报"未检测到混淆"但代码明显乱 | 可能只是名字混淆（Rename），de4dot 不管这个，靠 dnSpy 人工重命名 |
| 报错/卡住 | ConfuserEx 的 anti-tamper / 常量加密 → 见第 4 节 |
| 跑完仍不能运行 | 去混淆改坏了强名称 → 用 `-p` 指定正确混淆器重试 |

---

## 3. dnSpy 反编译与调试

```bash
# 打开（推荐 dnSpyEx 社区维护版）
dnSpy.exe suspect_cleaned.exe
```

dnSpy 关键操作：

| 目标 | 操作 |
|---|---|
| 看反编译 C# | 左侧树选类 → 右侧直接出 C# |
| 看 IL | 视图切 "IL" 或右键 "Edit IL Instructions" |
| 找入口 | `<Module>::.cctor` / `Main` / `Program.Main` |
| 全局搜字符串 | Ctrl+Shift+K（搜 `ldstr` 的字面量） |
| 全局搜类型/方法 | Ctrl+K |
| 下断点调试 | 断点后 F5，可看局部变量与调用栈 |
| 改代码并重编译 | 右键方法 → Edit Method Body → 改 C# → Compile |
| 导出整个工程 | File → Export to Project（得到可编译的 .csproj） |

> **调试是 .NET 逆向的最大优势**：能像源码级一样单步，比原生逆向快得多。
> 但要在**隔离虚拟机**里跑（样本可能是恶意代码）。

---

## 4. 顽固混淆的处理

### 4.1 ConfuserEx 系

| 保护 | 特征 | 处理 |
|---|---|---|
| Rename | 类/方法名变成乱码 | dnSpy 手工重命名；或写脚本按调用模式批量重命名 |
| Control Flow | 反编译出来是一堆 `switch`/goto | de4dot `-p cf` 多数能还原；剩下的靠 dnSpy 调试看真实走向 |
| Constants | 字符串/数字在运行时解密 | hook 解密函数，或 dnSpy 断点后看返回值 |
| Reference Proxy | 方法调用被包一层代理 | de4dot 处理；残留的靠调用链追踪 |
| Anti-Tamper | 启动时校验自身，改了就崩 | 先 patch 校验，或直接调试（不改文件） |
| Anti-Debug | 检测调试器 | dnSpy 有 anti-anti-debug 选项；必要时 patch 检测函数 |

### 4.2 常量/字符串解密

```csharp
// 典型形态：静态解密函数 + 密文数组
static string Dec(string s) { /* XOR / AES / 查表 */ }
// 用法：Dec("Uryyb") 之类

// 处理：
// 1) dnSpy 断点打在 Dec 的 return 处
// 2) 触发调用，看返回值（最快）
// 3) 或把 Dec 的方法体复制出来，在独立 C# 工程里批量解全部密文
```

批量解密骨架：

```csharp
// 把原程序的 Dec 逻辑抠出来（用 dnSpy Export to Project 更省事）
static string Dec(string s) { /* 原样复制 */ }
static void Main() {
    string[] enc = { "Uryyb", "Jbeyq" };      // 从 IL 的 ldstr 里批量提取
    foreach (var e in enc) Console.WriteLine(Dec(e));
}
```

### 4.3 从 IL 抓字符串

```bash
# monodis（Mono）或 ildasm（.NET SDK）
monodis --output=out.il suspect_cleaned.exe
ildasm /out=out.il suspect_cleaned.exe

# 抓 ldstr 的字面量（这是最快的"看有没有明文线索"）
grep -n 'ldstr' out.il | head -50
```

---

## 5. 资源与配置提取

```csharp
// .NET 资源常藏 payload / 配置
// dnSpy：左侧树 → Resources → 双击查看，右键 Save 导出

// 脚本化提取：
```

```python
# 用 pythonnet + System.Reflection 批量导资源（需 .NET 运行时）
# 更省事：dnSpy 手点导出，或 dnSpy Export to Project 后直接在工程里读
```

常见资源形态：

| 形态 | 说明 |
|---|---|
| 明文 JSON/XML | 直接读，C2 配置常见 |
| Base64 / GZip 压缩 | 解一层即可 |
| AES 加密 + 内嵌密钥 | 在 IL 里找密钥 → 离线解 |
| 二次 PE / shellcode | 导出后走 `09` 或原生分析 |

---

## 6. 与原生逆向的衔接

```
.NET 层拿到：
├─ 加密算法（C# 实现）        → 直接照抄成 Python 复现
├─ 密钥/盐/IV                 → 记录，离线验算
├─ C2 地址与协议              → 抓包对照
├─ 释放的 payload（PE/dll）    → 转 `09-packed-pe-unpack` 或原生逆向
└─ 校验逻辑（License/注册）    → dnSpy 改方法体 → 编译 → 验证
```

---

## 7. 完成判据

- [ ] 已确认是 .NET（CLR 头 + 节名 + mscoree 导入）
- [ ] 混淆器类型已识别，de4dot 跑过（或说明为何跳过）
- [ ] 关键字符串/常量已批量解出（不是逐个手点）
- [ ] 有 dnSpy 调试记录（断点位置 + 观察到的值）
- [ ] 若改了代码重编译，说明是否影响强名称/签名
- [ ] 恶意样本只在隔离环境运行
