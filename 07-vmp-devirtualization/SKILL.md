---
name: android-vmp-devirtualization
description: 中文触发：VMP 还原、虚拟机保护、去虚拟化、opcode 表、字节码提取、Java2C、native 桥接、解释器定位、VMProtect ｜ Android so 层 VMP / Java2C 的判定与还原：证明内层字节码 VM 的四条数据流、解释器定位、opcode 与操作数语义恢复、字节码提取、独立模拟器、覆盖率与等价性证明。含 VMProtect 动态去虚拟化的思路。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [VMP, 去虚拟化, opcode表, 字节码, Java2C, 自定义VM, 迷宫题]
---
# VMP / Java2C 判定与去虚拟化

> **最重要的一句**：**「有 state 变量 + 跳转表」不等于 VMP。没有"字节码取指"就是原生 CFF，归 `android-ollvm-deobfuscation` 处理。**
> 把 CFF 报成 VMP，是这类分析里最常见的结论性错误。

## 何时使用

- 关键方法变 `native`，so 里找不明显的实现
- 还原后的 dex 方法仍在调 `JniLib.cV/cI/cL` 这类桥接
- 需要判断"到底有没有内层字节码 VM"
- 要真正把一个受保护方法还原成可读逻辑

---

## 1. 先证明：有没有内层字节码 VM

必须**四条数据流全部成立**才能叫 VMP：

```
1. 存在变化的 VM PC，从某处读取指令字节/字
2. 解码逻辑从这些字节推出 opcode 与操作数
3. 解码结果选中一个稳定的 handler（或语义分支）
4. handler 更新 VM 状态，并最终回到下一次取指或终止
```

对照：

| 观察 | 结论 |
|---|---|
| 只有 state 变量 + 大 switch，无取指 | **原生 CFF**，去 `android-ollvm-deobfuscation` |
| 有 JNI 桥接 + 数字 dispatch ID，但无取指 | **只是 native 实现**，不是 VMP |
| 有取指 + 解码 + 稳定 handler 表 | 内层 VMP，继续本流程 |
| handler 里又设了外层 CFF state | 外层 state **不是** opcode，别混 |

```bash
# 1) JNI 边界：找 native 方法对应符号
nm -D libtarget.so | grep -i 'Java_'
# 2) 巨型函数（解释器通常 > 2KB + 一条大 switch）
r2 -q -c 'aaa; afl~[0]' libtarget.so | sort -k3 -n -r | head
# 3) 分派特征
r2 -q -c 'aaa; pdf @ 0x...' libtarget.so | grep -E 'br x|ldrsw|adrp|br\s'
```

---

## 2. 固定范围（先锁一个方法，别贪）

默认只做**一个 JNI wrapper 或一个受保护方法**。记录：

- 输入 / 输出 / 副作用（Java 字段写、buffer、异常、JNI 调用）
- 终止行为（return / throw / abort）
- 模块 + RVA（所有地址都归一化成 `module + RVA`，不要写裸地址）

> 只有把**每个**受保护入口都盘点过，并证明 opcode / bytecode / 路径 / 环境四个全域都覆盖，
> 才能声称"整个 so 去虚拟化完成"。还原一个 wrapper 永远不等于全库完成。

---

## 3. 确定性重放

```
记录：APK/SO hash、ABI、wrapper、参数、模块基址、环境
固定：时间、随机、文件、属性、网络响应、线程输入、JNI 返回值
要求：两次全新运行得到相同的 VM-PC/opcode 序列与外部可见结果
```

工具选型：

| 需要什么 | 用什么 |
|---|---|
| 需要 JNI / Android 状态 | unidbg |
| 纯 CPU 解释器、无系统依赖 | Unicorn |
| 需要真机状态或对抗反模拟 | Frida / 调试器 |

---

## 4. 抓原始 trace（这是全部结论的地基）

找四个**行为地标**（不要找固定指令）：

1. 字节码基址或初始游标赋值
2. 取指前的 VM PC
3. 取指后的 VM PC 与原始 opcode
4. 间接 handler 跳转

要求：在取指/handler 范围内，**每一条执行的 native 指令都有一条事件**，字段固定：

```
run_id | 单调递增 seq | tid | module hash/base | PC/RVA
指令字节 | 助记符/操作数 | 命中的分支目标
+ 四个地标处的寄存器/栈快照 + VM-PC 字节
```

**块级 trace、热点统计、控制台片段都不能替代有序指令日志。**

trace 太大时：缩小 module/RVA 范围或输入用例，**离线**用搜索与统计处理——不要往模型上下文里塞百万行。

**一条虚拟指令的定义**：从取指后状态 → 穿过所有外层 CFF 块 → 到下一次取指前或终止，这一整段。
handler 入口只设了个 CFF state，那不是这条指令的语义。

---

## 5. 判别性用例矩阵

一次只变一个因子，覆盖：

```
正常 / null / 空 / 零 / 一 / 符号边界 / 长度边界 / 非法类型 / 非法索引 / 翻转分支 / 抛异常
```

- 至少要**两个用例**才能给某个变量定角色
- 定角色用相关性 + 内存别名交叉验证：VM context、虚拟栈/寄存器组、当前对象、输出游标、VM PC
- 失败用例也要保留（是证据）

---

## 6. 恢复操作数与语义

```
1. dump 取指游标周围的字节
2. 沿这条指令的执行切片，跟完后续所有字节码读取
3. 推出：指令长度、立即数宽度、符号性、字节序、寄存器索引、相对/绝对分支目标
4. 校验：解一条指令后必须精确落在下一次观察到的 VM PC 上
5. 区分：原始 opcode 槽位 / 唯一 handler / 别名 / 非法默认槽
```

每个有效 opcode 记录成固定行：

```text
raw opcode | operand format | instr length | handler RVA | VM-PC delta
stack/register effect | memory/JNI side effect | branch behavior
validation cases | confidence
```

用判别性取值区分：ADD vs XOR、操作数顺序、宽度、比较、移位、符号扩展。
**未解开的候选要明确写成"未解"，不要猜成某个助记符。**

---

## 7. 逐指令去外层 CFF

- 把**一条指令切片**或一小块共享 handler 送去符号执行；不要对整个扁平化 wrapper 跑无约束符号执行
- 从具体前态出发，把真实 trace 当作已观察边
- 合并五类边：已观察 / 符号可行 / 静态推断 / 不可行 / 未解析
- 验证 live-out：寄存器、标志、内存、下一 VM PC、终止效果

---

## 8. 提取字节码 + 建独立工具

```python
# 独立模拟器骨架（在受保护进程之外跑）
while state.running:
    opcode = bytecode[state.pc]
    state.pc += 1
    state.pc = handlers[opcode](state, bytecode, state.pc)
```

- 变异前先 dump 每个 wrapper 的字节码与 VM 数据：记录 base / 逻辑长度 / hash / 重定位或解密状态 / 来源 run
- 写目标专用反汇编器：处理变长操作数，遇到未知或截断**显式停下**，不许丢同步
- 每条虚拟指令后与 unidbg / 真机对比：VM PC、虚拟寄存器/栈、相关内存、JNI 调用、异常、最终输出

---

## 9. 覆盖率与等价性（"完成"的定义）

```
opcode 全域  ← handler 表
指令位点/边全域 ← 完整字节码解码
方法全域    ← wrapper 元数据
```

只有下面六条**全部**成立，才能说某个方法「fully devirtualized」：

1. 每条声称的虚拟指令都能由**已 hash 的原始 native 指令 trace** 重建
2. 每个有效字节码位点都能解码且不失同步
3. 每条可行虚拟边、分支结果、终止都已重放，或有可辩护的不可行性证明
4. 每个可达 opcode 都有证据支撑的操作数与状态效果
5. 独立模拟器在正常/边界/null/异常用例上中间态与副作用一致
6. 不存在能改变已声称路径的未解环境依赖

---

## 10. VMProtect 3.x 动态去虚拟化（跨平台可借鉴）

适用于**纯函数**（路径有限、无副作用）被 VMProtect 虚化的情况。核心直觉：

```
混淆后的 trace T' = 原始指令 T + VM 指令 VM(T)
把两条子序列分开 → 就能从 T' 重建原始一条路径 → 覆盖所有路径 → 重建原函数
```

五步：

```
1. 定位被虚化函数与参数（读代码即可：起止地址、寄存器参数、返回点）
2. 用 DBI（Pin / DynamoRIO / 任意 emulator）生成该地址范围的 trace
3. 回放 trace，构造符号表达式，得到输入与输出的关系
4. 对符号表达式做优化，尽量剔除 VM 引入的指令
5. 把符号表示 lift 到 LLVM-IR，编译出未受保护的等价实现
```

适用边界（照实写进结论）：

- 单基本块（不论多大）效果很好——算术运算保护常见此形态
- 多基本块属于实验性；已能处理 2 块的样本，但不保证更多
- 动态法的天然优势：绕过自修改代码、密钥与操作数加密这类静态保护

参考实现要点：trace 行格式 `mr:`（内存读）/ `r:`（寄存器）/ `i:`（指令带字节），
回放时按顺序重建状态，符号化时把 VM 相关寄存器视为不可观测、只保留输入→输出关系。

---

## 11. 完成与交棒

| 情况 | 结论 / 下一棒 |
|---|---|
| VMP 替换了 Java 方法 | 还原逻辑 → smali/DEX → `android-dex-rebuild` |
| 保护的是 native 算法 | 产出可读 native/Python/C 实现，或替换副本 so |
| 只证明是原生 CFF | 回 `android-ollvm-deobfuscation` |
| 卡在环境依赖 | 补 JNI 环境（按证据，不许 catch-all） |
| 覆盖率平台期 | 从随机探测切到谓词定向输入或静态表分析 |

**交付物清单**：范围契约、静态语料身份（hash）、确定性重放记录、原始逐指令 trace 文件及 hash、
VM 角色图、opcode/槽位/handler 表、字节码与数据 hash、指令表、反汇编、虚拟 CFG、
外层 CFF 还原证据、覆盖缺口、独立模拟器、等价性结果、最终 lift 产物。
并且必须写清：**哪个 wrapper、哪些输入、哪些路径、哪些 opcode 是完整的**。

---

## 12. 自定义 VM / 字节码逆向（CTF 与自研虚拟机）

> 前面 1–11 节讲「商业 VMP 怎么判、怎么去虚拟化」。这一节讲**更常见的一类**：
> 目标自己实现了一个小虚拟机（CTF 题、自研保护、游戏逻辑外置），指令集是本程序私有的。
> 打法完全不同：**不要去读 handler 的汇编，先写出它的 ISA 规格，然后反汇编字节码。**

### 12.1 识别：五类分派器

| 二进制特征 | VM 类型 | 起手 |
|---|---|---|
| `while(1){ switch(bytecode[pc]) }` | switch 分派 | 每个 case 映射成一个操作 |
| `jmp [table + opcode*8]` | 表分派 | dump 跳转表，逐个分析 handler |
| 对字节值做 if-else 链 | if 链分派 | 同 switch，只是语法不同 |
| 大量 push/pop | 栈式 VM | 先定 push/pop/算术三类 |
| `reg[X] = ...` 数组操作 | 寄存器式 VM | 映射寄存器下标到操作 |
| 二维网格 + 方向输入 | 迷宫题 | 提网格，跑 BFS/DFS |

VM 的五个组成部分（找齐这五个就能建模）：

```
1. 字节码程序（数据段里的一段连续字节）
2. PC / IP（当前指令位置）
3. 寄存器组 或 栈（VM 状态）
4. 内存 / 数据区
5. 分派循环：取指 → 解码 → 执行
```

### 12.2 六步分析法

**Step 1 找分派器**：大 switch 在循环里 / 函数指针数组按字节索引 / 圈复杂度极高的单函数 / 对某数据缓冲区逐字节读的交叉引用。

**Step 2 映射 opcode**（这一步是全部工作的核心）：

| 属性 | 怎么定 |
|---|---|
| opcode 值 | case 编号或表下标 |
| 操作类型 | 看它对寄存器/栈做了什么 |
| 操作数个数 | opcode 之后消耗几个字节 |
| 操作数类型 | 立即数 / 寄存器下标 / 内存地址 |
| 副作用 | 输出、写内存、改标志 |

**Step 3 提字节码**：

```python
import struct
with open('challenge', 'rb') as f:
    f.seek(bytecode_offset)
    bytecode = f.read(bytecode_length)
# IDA 里：bytecode = idc.get_bytes(bytecode_addr, bytecode_len)
```

**Step 4 写反汇编器**（关键产出，之后一切靠它）：

```python
OPCODES = {
    0x00: ("nop",  0),
    0x01: ("push", 1),   # 压立即数（1 字节）
    0x02: ("pop",  0),
    0x03: ("add",  0),
    0x04: ("sub",  0),
    0x05: ("xor",  0),
    0x06: ("cmp",  0),
    0x07: ("jmp",  2),   # 16 位地址
    0x08: ("je",   2),
    0x09: ("jne",  2),
    0x0A: ("mov",  2),
    0x0B: ("load", 1),
    0x0C: ("store",1),
    0x0D: ("print",0),
    0x0E: ("read", 0),
    0xFF: ("halt", 0),
}

def disassemble(bytecode):
    pc = 0
    while pc < len(bytecode):
        op = bytecode[pc]
        if op not in OPCODES:
            print(f"  {pc:04x}: UNKNOWN {op:#04x}")
            pc += 1
            continue
        mnemonic, n = OPCODES[op]
        operands = bytecode[pc+1:pc+1+n]
        print(f"  {pc:04x}: {mnemonic:8s} " + ' '.join(f'{b:#04x}' for b in operands))
        pc += 1 + n
```

**Step 5 分析反汇编结果**：找 `read`（输入点）→ 追数据流 → 找比较 → 反推变换（常见是 XOR/ADD 后比常量）。

**Step 6 解**：简单变换手工反推；复杂交 Z3 约束；迷宫提网格跑路径。

### 12.3 三类常见 VM 的指令表

**栈式**（像 JVM/Python 字节码）：

| Opcode | 操作 | 栈效果 |
|---|---|---|
| PUSH imm | 压立即数 | `[...] → [..., imm]` |
| POP | 丢栈顶 | `[..., a] → [...]` |
| ADD | 顶两数相加 | `[..., a, b] → [..., a+b]` |
| SUB | 相减 | `[..., a, b] → [..., a-b]` |
| MUL | 相乘 | `[..., a, b] → [..., a*b]` |
| XOR | 异或 | `[..., a, b] → [..., a^b]` |
| CMP | 比较 | `[..., a, b] → [..., (a==b)]` |
| JMP addr | 无条件跳 | 无 |
| JZ addr | 顶为 0 跳 | `[..., a] → [...]` |
| PRINT | 输出栈顶字符 | `[..., a] → [...]` |
| READ | 读一个字符入栈 | `[...] → [..., input]` |
| HALT | 停 | — |

**寄存器式**（像 x86/ARM）：

| Opcode | 格式 | 操作 |
|---|---|---|
| MOV r, imm | `01 RR II II` | `reg[R] = imm16` |
| MOV r1, r2 | `02 R1 R2` | `reg[R1] = reg[R2]` |
| ADD r1, r2 | `03 R1 R2` | `reg[R1] += reg[R2]` |
| SUB r1, r2 | `04 R1 R2` | `reg[R1] -= reg[R2]` |
| XOR r1, r2 | `05 R1 R2` | `reg[R1] ^= reg[R2]` |
| CMP r1, r2 | `06 R1 R2` | `flags = cmp(r1,r2)` |
| JMP addr | `07 AA AA` | `pc = addr` |
| JE addr | `08 AA AA` | 相等则 `pc = addr` |
| LOAD r, [addr] | `09 RR AA` | `reg[R] = mem[addr]` |
| STORE [addr], r | `0A AA RR` | `mem[addr] = reg[R]` |
| SYSCALL | `0B` | 按 `reg[0]` 做 IO |
| HALT | `FF` | 停 |

**BF 类 / 深奥 VM**：

| BF 指令 | VM 等价 | 说明 |
|---|---|---|
| `>` | INC ptr | 数据指针右移 |
| `<` | DEC ptr | 左移 |
| `+` | INC [ptr] | 字节加一 |
| `-` | DEC [ptr] | 字节减一 |
| `.` | OUTPUT [ptr] | 输出 |
| `,` | INPUT [ptr] | 输入 |
| `[` | JZ 前跳 | 字节为 0 则跳过 `]` |
| `]` | JNZ 后跳 | 字节非 0 则回到 `[` |

### 12.4 迷宫题专章

识别：读方向输入（WASD/UDLR/方向键）、数据段里有二维数组、跟踪 (x,y)、到达特定坐标判胜。

提网格：

```python
MAZE_ADDR, WIDTH, HEIGHT = 0x601060, 20, 15
maze = []
for row in range(HEIGHT):
    line = ""
    for col in range(WIDTH):
        cell = data[MAZE_ADDR + row*WIDTH + col - base_addr]
        line += {0:".", 1:"#", 2:"S", 3:"E"}.get(cell, "?")
    maze.append(line)
    print(line)
```

BFS 求解：

```python
from collections import deque

def solve_maze(maze, start, end):
    rows, cols = len(maze), len(maze[0])
    dirs = {'U': (-1,0), 'D': (1,0), 'L': (0,-1), 'R': (0,1)}
    q = deque([(start, "")]); visited = {start}
    while q:
        (r, c), path = q.popleft()
        if (r, c) == end: return path
        for name, (dr, dc) in dirs.items():
            nr, nc = r+dr, c+dc
            if 0 <= nr < rows and 0 <= nc < cols and maze[nr][nc] != '#' and (nr, nc) not in visited:
                visited.add((nr, nc)); q.append(((nr, nc), path+name))
    return None

start = end = None
for r, row in enumerate(maze):
    for c, cell in enumerate(row):
        if cell == 'S': start = (r, c)
        if cell == 'E': end = (r, c)
print("PATH:", solve_maze(maze, start, end))
```

方向编码对照（**很容易搞错，逐个试**）：

| 编码 | 上 | 下 | 左 | 右 |
|---|---|---|---|---|
| WASD | W | S | A | D |
| UDLR | U | D | L | R |
| 方向键 | 0x48 | 0x50 | 0x4B | 0x4D |
| 数字 | 1 | 2 | 3 | 4 |
| 私有 opcode | 0x01 | 0x02 | 0x03 | 0x04 |

### 12.5 写 Ghidra 处理器模块（可选，长期收益）

同一 VM 反复出现时，写一次 Sleigh 规格，之后 Ghidra 直接反汇编字节码：

```
define space ram      type=ram_space      size=2 default;
define space register type=register_space size=1;
define register offset=0 size=1 [ R0 R1 R2 R3 FLAGS PC SP ];

define token opcode(8)
    op = (0,7)
;

:NOP  is op=0x00 { }
:PUSH imm is op=0x01; imm { SP = SP - 1; *[ram]:1 SP = imm; }
:POP  is op=0x02 { SP = SP + 1; }
:ADD  is op=0x03 { local a = *[ram]:1 (SP+1); *[ram]:1 (SP+1) = a + *[ram]:1 SP; SP = SP + 1; }
```

### 12.6 多层 VM（VM in VM）

```
1. 先完整分析外层 VM
2. 导出内层字节码
3. 对内层重复整套分析
4. 也可以考虑：符号执行可能直接穿透嵌套（angr 把整个 VM 当约束系统）
```

### 12.7 CTF 解题节奏

```
1. 跑一遍：输入什么？成功/失败输出什么？
2. 进 IDA/Ghidra 找主循环：while + switch 或间接跳转
3. 定位五个组件：字节码在哪、PC 在哪、寄存器/栈在哪、IO 在哪
4. 映射全部 opcode（写成 ISA 规格表）
5. Python 写反汇编器，输出可读汇编
6. 读反汇编：找 read → 追变换 → 找比较
7. 解：手工反推 / Z3 / 迷宫寻路
```

### 12.8 完成判据（本节）

- [ ] 分派器类型写明（switch / 表 / if 链 / 其他）
- [ ] ISA 规格表完整（opcode / 操作数格式 / 指令长度 / 语义）
- [ ] 反汇编器能全量输出且遇未知 opcode 显式停下（不丢同步）
- [ ] 字节码已提取并记录 base / 长度 / hash
- [ ] 找到输入点、变换链、比较点三要素
- [ ] 若多层 VM：外层完整后才动内层
