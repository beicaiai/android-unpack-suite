---
name: re-methodology
description: 中文触发：逆向总纲、逆向四阶段、RE 方法论、工具选型、调用约定、代码模式识别 ｜ 逆向工程总纲：侦察 → 静态 → 动态 → 文档四阶段的通用方法论、工具链选型、脚本环境（IDAPython/Ghidra/r2pipe/pwntools/capstone/keystone/unicorn/angr/Triton）、调用约定速查、常见代码模式识别。作为本包所有章节的入口。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: reverse
triggers: [逆向, re, 方法论, methodology, 逆向工程, 工具选型, 调用约定]
---
# 逆向工程总纲（先读这章）

> 本包其余章节都是**专题**。当你不知道从哪下手、或目标类型不明时，先按这章的四阶段跑一遍。

## 何时使用

命中任一情形就读这章：

- 拿到一个**不知道是什么**的文件（APK / EXE / ELF / DLL / .so / 未知），不知道从哪下手
- 知道目标类型，但**不知道该用本包哪个专题**（路由见第 0 节）
- 需要**选工具**：IDAPython / Ghidra / r2pipe / pwntools / angr / Unicorn 之间拿不定
- 需要**查调用约定**（x64 Windows 的 RCX 还是 RDI、JNI 前两个参数是什么）
- 需要**认加密算法**（看到常量但不知道是 AES 还是 SM4）
- 任务跨多个专题（先脱壳 → 再反混淆 → 再找算法），需要一套统一的推进节奏

**不适用**：已经明确知道要做什么、且专题章节已经读过的情形——直接照专题执行即可。

## 0. 本包路由

| 你的目标 | 去哪 |
|---|---|
| Android APK 加壳，不知道第几代 | `01-shell-detect` |
| Frida 起不来 / 进程被杀 | `02-anti-debug` |
| 一代壳要 dump DEX | `03-dex-dump` |
| 有加密容器要解密 | `04-gen2-container` |
| 方法体被抽空要重建 | `05-dex-rebuild` |
| so 被平坦化/BCF/MBA/字符串加密 | `06-ollvm-deobfuscation` |
| 疑似 VMP / Java2C / 自定义字节码 VM | `07-vmp-devirtualization` |
| 四代白盒加密 | `08-whitebox-crypto` |
| PE/ELF 被 UPX 或改造头壳包着 | `09-packed-pe-unpack` |
| CTF pwn / ELF 保护机制绕过 | `10-binary-protection-bypass` |
| .NET 程序 / ConfuserEx 等混淆 | `11-dotnet-reverse` |

---

## 1. 脚本环境（按目标选，不要背全）

| 环境 | 语言 | 什么时候用 |
|---|---|---|
| **IDAPython** | Python | 主力。反编译、批量改注释、写自定义分析 pass |
| **IDALib** | Python | IDA 9+ 无 GUI 批量分析（服务器/流水线） |
| **Ghidra scripting** | Java / Jython | 免费方案；写 Sleigh 处理器模块处理自定义 VM |
| **r2pipe** | Python | 快速脚本化、批量二进制扫描 |
| **pwntools** | Python | CTF pwn、进程交互、ROP 构造 |
| **capstone** | 多语言 | 反汇编库（写自己的 disassembler） |
| **keystone** | 多语言 | 汇编库（写 shellcode / patch） |
| **unicorn** | 多语言 | CPU 模拟（解密例程、算法复现、绕过反调试） |
| **angr** | Python | 符号执行（路径爆炸可控时最省力） |
| **Triton** | Python | 动态符号执行（谓词求解、CFF 还原） |

---

## 2. 四阶段方法论

### Phase 1 侦察

```
1. 文件识别：file / DIE（Detect It Easy）/ PE-bear
   → 类型、架构、编译器、是否 .NET/Go/Rust/Unity
2. 元数据：strings（宽字符也要）/ imports / exports / 资源 / 版本信息
3. 壳与保护：DIE / PEiD / checksec
   → 加壳？混淆？反调试？VM 保护？
4. 初判：复杂度、可疑区段、从哪开始
```

**这一步的产出决定后面所有工作量**。跳过它直接进 IDA，八成要在错误的方向上耗半天。

### Phase 2 静态

```
1. 载入反汇编器，配置正确的分析选项（架构/基址/编译器签名）
2. 找入口：main / 导出函数 / 回调 / DllMain / JNI_OnLoad
3. 铺结构：函数、基本块、控制流
4. 标注：重命名函数、定义结构体、加注释（边分析边写，别攒到最后）
5. 交叉引用：数据流与代码流
```

### Phase 3 动态

```
1. 环境：隔离 VM、网络监控、API hook（分析样本时断网更省事）
2. 断点策略：入口 → API → 关键地址（从静态里挑）
3. 记录：行为、API 调用序列、内存访问
4. 输入操纵：改输入看行为变化（这是最快的语义验证）
```

### Phase 4 文档

```
1. 函数：用途 / 参数 / 返回值
2. 结构：布局 / 字段含义
3. 算法：伪代码 / 流程图
4. 结论：关键发现、可疑行为、漏洞点
```

> **阶段 4 不是可选项**。没有文档的逆向，一周后自己都读不懂。

---

## 3. 调用约定速查

| 平台 | 参数传递 | 清理方 |
|---|---|---|
| x86 cdecl | 栈，右到左 | 调用者 |
| x86 stdcall | 栈，右到左 | 被调用者 |
| x86 fastcall | ECX, EDX，其余栈 | 被调用者 |
| x64 Windows | RCX, RDX, R8, R9，其余栈 | 调用者（含 32 字节 shadow space） |
| x64 System V | RDI, RSI, RDX, RCX, R8, R9，其余栈 | 调用者 |
| ARM32 | R0-R3，其余栈 | 调用者 |
| ARM64 | X0-X7，其余栈 | 调用者 |
| JNI (arm64) | JNIEnv*, jobject/thiz, 其余同 ARM64 | — |

---

## 4. 常见代码模式识别

```c
// 字符串 XOR 解密（最常见）
for (int i = 0; i < len; i++) str[i] ^= key;

// 栈字符串（逐字节 mov，strings 抓不到）
char s[8];
*(DWORD*)s = 0x6C6C6548;      // "Hell"
*(DWORD*)(s+4) = 0x6F;        // "o\0"

// API hash 解析
hash = 0;
while (*name) hash = ror(hash, 13) + *name++;

// 反调试
if (IsDebuggerPresent()) exit(1);

// 完整性自校验
if (crc32(text_section) != EXPECTED) exit(1);
```

### 加密算法指纹

| 算法 | 特征常量 |
|---|---|
| AES | S-box `63 7C 77 7B F2 6B 6F C5`；轮常量 `01 02 04 08 10 20 40 80 1B 36` |
| SM4 | S-box `D6 90 E9 FE CC E1 3D B7`；FK `A3B1BAC6` |
| ChaCha20 | `expand 32-byte k` |
| Base64 | `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/` |
| CRC32 | 多项式 `0xEDB88320` |
| MD5 | 初始值 `67452301 EFCDAB89 98BADCFE 10325476` |
| SHA256 | 初始值 `6A09E667 BB67AE85 3C6EF372 A54FF53A` |

---

## 5. 工具选型决策

```
目标是什么？
├─ 只是想跑起来看行为           → 动态优先（调试器 + API monitor）
├─ 要找算法/密钥               → 静态定位 + 动态验证（两边对）
├─ 被壳/混淆挡住               → 先脱壳去混淆（09 / 06），再回来
├─ 自定义 VM / 字节码          → 07（写 disassembler，别硬读汇编）
├─ 要写自动化                   → IDAPython / Ghidra script / r2pipe
├─ CTF 约束求解                → angr（路径可控时）；否则自己写模拟器
└─ 保护机制挡着利用             → 10
```

---

## 6. 完成判据

- [ ] 四阶段都走过，每阶段的产出有落盘（不是只在脑子里）
- [ ] 工具链版本记录（不同 IDA/Ghidra 版本结论可能不同）
- [ ] 关键函数有重命名与注释，结构体有定义
- [ ] 算法/协议有伪代码或流程图，能给别人复现
- [ ] 结论区分「已证实」与「推测」
