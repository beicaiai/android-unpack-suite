---
name: android-ollvm-deobfuscation
description: 中文触发：OLLVM 反混淆、控制流平坦化、去平坦化、BCF、虚假控制流、指令替换、MBA、字符串加密、Hikari、Goron、Pluto、D-810、deflat ｜ so 层混淆还原的完整打法：分支判型（OLLVM/Hikari/Goron/Pluto/Arkari/movfuscator）→ 平坦化还原 → 虚假控制流与 MBA 化简 → 字符串解密 → 导入隐藏 → 反反汇编。产出可读伪代码。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [OLLVM, 反混淆, 控制流平坦化, BCF, MBA, Hikari, D-810]
---
# OLLVM / Hikari 反混淆

> **第一步永远是判型**：平坦化 / 虚假控制流 / 指令替换 / 字符串加密 / 导入隐藏——五类的还原手段不同。
> 跳过判型直接上 deflat，是浪费时间的最快方式。

## 何时使用

- so 的函数 F5 出来是一个巨大 switch + state 变量
- 满屏 `(a|b)-(a&b)` 之类的恒等变形
- 字符串全是运行时解密
- IAT / 导入表几乎空，靠 hash 解析 API

---

## 0.5 IDA/Ghidra 症状速查表

判型表在 §1，这里给一个更快的入口——**你在反编译器里看到了什么，直接查该走哪条路**。
三个字段：症状 → 可能的混淆 → 入手方向。

| IDA/Ghidra 中的症状 | 可能的混淆 | 入手方向 |
|---|---|---|
| 平坦 CFG、单个巨型 switch | 控制流平坦化 CFF | 符号执行还原 CFG（§2.2 deflat / §2.1 D-810） |
| 只有 `mov` 指令 | movfuscator | 去 movfuscator / 基于 trace 的还原 |
| `pushad`/`pushfd` → VM 入口 | VM 保护器（VMProtect/Themida） | 提取 handler 表 → 转 `android-vmp-devirtualization` |
| 代码执行前有 XOR/ADD 循环写 `.text` | SMC / 字符串加密 | 动态分析，循环结束后下断 dump（§4） |
| 不可能成立的条件（恒真/恒假） | 不透明谓词 / 垃圾代码 | 模式清除或 z3 判定（见下） |
| 所有字符串不可读 | 字符串加密 | hook 解密例程，或模拟执行（§4） |
| IAT 无导入 | 导入隐藏 | 跟踪 `GetProcAddress` / 哈希解析（§5.1） |

### 0.5.1 不透明谓词的 z3 判定

不透明谓词 = 条件恒真或恒假但不明显。四类常见形态：

| 类型 | 示例 | 恒求值 |
|---|---|---|
| 算术 | `x² ≥ 0` | 真 |
| 数论 | `x*(x+1) % 2 == 0` | 真（相邻整数之积必偶） |
| 指针 | 别名化后 `ptr == ptr` | 真 |
| 哈希 | `CRC32(const) == known` | 真 |

用 z3 一句话证明"恒真"——求解器返回 `unsat` 即条件永不成立：

```python
import z3
x = z3.BitVec('x', 32)
s = z3.Solver()
s.add(x * (x + 1) % 2 != 0)
print(s.check())   # unsat → 该条件恒为真 → 分支可安全折叠
```

四种清除手段（按代价从低到高）：模式匹配已知谓词族 → 抽象解释证明常量 →
z3 符号执行 `∀x: predicate(x)=True` → 动态 trace 观察分支从不/总是进入。

### 0.5.2 SMC（自修改代码）的标准五步

```
1. 找解密例程：找循环里 XOR/ADD/SUB 且目标是 .text 段
2. 在循环【结束后】下断点（不是在循环里）
3. 断点处 dump 解密后的内存区域
4. 把 dump 出来的代码在 IDA/Ghidra 里重新分析
5. 多层加密就每层重复一次
```

关键提醒：**断点必须在解密循环之后**。下在循环里只能看到中间态，
下在循环结束后才是可分析的明文代码。这与 §4 字符串加密的"hook 解密例程"是同一原则。

---

## 1. 判型表（照着对，别猜）

| IDA/Ghidra 里的症状 | 混淆类型 | 起手式 |
|---|---|---|
| 扁平 CFG + 单个巨型 switch + state 循环 | 控制流平坦化（CFF） | 符号执行还原 CFG / D-810 |
| 大量恒真恒假分支 + 垃圾块 | 虚假控制流（BCF） | Z3 证明谓词常量 / D-810 Simplify |
| `a ^ b` 变 `(a|b)-(a&b)` 之类 | 指令替换（MBA） | SiMBA / D-810 / InstCombine 反向 |
| 只有 `mov` 指令 | movfuscator | demovfuscator |
| 字符串运行时解密（全局加密表 + 解密函数） | 字符串加密 | hook 解密函数 / Unicorn 模拟 |
| 跳转走 relocation 表（BR/BLR 间接分发） | Hikari 特征 | 补 relocation 注释后再 deflat |
| 函数被拆成 wrapper + 真实体 | FCO / 函数包装 | 找 wrapper 的 tail call |
| 无导入、靠 hash 解析 | 导入隐藏 | 识别 hash 算法建查表 |

```bash
strings -a libtarget.so | grep -Ei 'hikari|ollvm|goron|pluto|arkari|obfuscator' | sort -u
r2 -q -c 'aaa; afl~?' libtarget.so | head -3     # 函数数量与未混淆版本对比
```

---

## 2. 控制流平坦化还原

### 2.1 D-810（IDA，首选）

```text
安装：把 D810 放进 IDA plugins 目录
使用：Edit → Plugins → D-810 → Unflatten / Simplify
适用：OLLVM 系（含 Hikari 的多数变体）、BCF、MBA
```

### 2.2 deflat（angr 符号执行）

```bash
git clone https://github.com/cq674350529/deflat
python3 deflat/deflat.py --file libtarget.so --addr 0x12340
# 适合：单入口、路径有限、无强反符号执行
```

### 2.3 Hikari 的 relocation 分发预处理

Hikari 用 BR/BLR 走 relocation 表分发。D-810 识别不了裸表，先把目标写进注释：

```python
# IDAPython：把 R_AARCH64_RELATIVE 表项指向的目标写成注释
import ida_bytes, ida_segment, idc
for seg_ea in range(ida_segment.getseg(0).start_ea, idc.get_inf_attr(idc.INF_MAX_EA), 8):
    val = ida_bytes.get_qword(seg_ea)
    if val and idc.is_loaded(val):
        idc.set_cmt(seg_ea, "target=0x%x" % val, 0)
```

### 2.4 Unicorn 采样辅助砍无效块

```bash
python3 _scripts/trace_unflatten.py libtarget.so 0x12340 --steps 200000
# 输出 trace_blocks.txt（实际走到的地址），剩下的恒假分支/垃圾块可批量标记
```

### 2.5 平坦化的语义判据（重要）

**有 state 变量 + 跳转表，但没有"字节码取指"** → 这是**原生 CFF**，不是 VMP。
不要因为看到大 switch 就报"VMP 虚拟化"。VMP 判据见 `android-vmp-devirtualization`。

---

## 3. 虚假控制流（BCF）与 MBA

| 手法 | 还原 |
|---|---|
| 不透明谓词 `x²≥0` / `x*(x+1)%2==0` | Z3 证明恒真/恒假 → 删分支 |
| MBA `(x&y)+(x|y) == x+y` | SiMBA / D-810 Simplify |
| `~(~x & ~y) == x|y`（De Morgan） | 同上 |
| 死代码（写后永不读） | def-use 链剪枝 |

```python
import z3
x = z3.BitVec('x', 32)
s = z3.Solver()
s.add(x * (x + 1) % 2 != 0)
print(s.check())   # unsat → 谓词恒真，分支可删
```

```bash
pip install simba-simplifier
python3 -c "from simba import simplify_mba; print(simplify_mba('(a|b)+(a&b)-(~a&b)'))"
```

---

## 4. 字符串解密

| 模式 | 恢复 |
|---|---|
| XOR 循环（写回自身） | 解密后断点 dump / Unicorn 模拟 |
| 栈字符串（`mov [esp], 'H'` 逐字节） | 脚本重组栈槽 |
| RC4 加密块 + 二进制内密钥 | 提取密钥离线解 |
| AES + 运行时派生密钥 | 解密后 hook |
| 逐引用解密（Goron 式） | hook `strlen`/`strcmp` 上游最省事 |

```javascript
// Frida：解密函数返回处批量 dump
const base = Module.findBaseAddress("libtarget.so");
Interceptor.attach(base.add(0x1a2b4), {          // 解密函数偏移
  onLeave: function (ret) {
    try { console.log("[str] " + ret.readCString()); } catch (e) {}
  }
});
```

---

## 5. 导入隐藏 / 反反汇编

### 5.1 hash 解析 API

| 算法 | 公式 | 常见来源 |
|---|---|---|
| ROR13 | `h = (h >> 13 \| h << 19) + c` | Metasploit shellcode |
| djb2 | `h = h*33 + c` | 各类恶意代码 |
| CRC32 | 函数名 CRC32 | 成熟壳 |
| FNV-1a | `h = (h ^ c) * 0x01000193` | 现代恶意代码 |

恢复：识别算法 → 对已知 API 名全量算 hash → 建反查表 → 批量注释。

### 5.2 反反汇编

| 手法 | 修法 |
|---|---|
| 重叠指令（`jmp $+2; db 0xE8`） | 从正确偏移重新定义（U → C） |
| 跳进多字节指令中间 | 强制在目标处重新分析 |
| `jz $+5; jnz $+3` 恒跳 | 改成无条件 jmp |
| `push addr; ret` 代替 jmp | 识别为跳转 |
| 异常流（真代码在 handler 里） | 分析异常处理链 |

---

## 6. 完成判据

- [ ] 判型写明（CFF / BCF / MBA / 字符串 / 导入隐藏 / movfuscator / 变体名）
- [ ] 还原前后函数规模对比有数字（基本块数、伪代码行数）
- [ ] 关键函数 F5 出可读伪代码，或明确写出「未还原原因」
- [ ] 未把原生 CFF 误报为 VMP（若报 VMP，必须另有取指证据）
- [ ] 字符串解出的明文有落盘（不是只打了日志）

## 7. 交下一棒

| 现象 | 下一棒 |
|---|---|
| 还原后仍看到"取指→解码→分派 handler" | `android-vmp-devirtualization` |
| 只剩常量全加密 + 查找表运算 | `whitebox-cryptanalysis` |
| 已可读，要改代码 | 回 `android-dex-rebuild` 做重打包 |
