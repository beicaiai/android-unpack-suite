---
name: whitebox-cryptanalysis
description: 中文触发：白盒加密、白盒 AES、白盒 SM4、查找表提取、DCA、DFA、差分计算分析、差分故障分析、BGE 攻击、外部编码、密钥恢复 ｜ 白盒加密的完整分析与攻击章：白盒结构识别、表提取、DCA（差分计算分析）、DFA（差分故障分析）、BGE 代数攻击、外部编码处理、等价实现复刻。含可运行脚本。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: cryptanalysis
triggers: [白盒, whitebox, DCA, DFA, BGE, 查找表, 密钥恢复]
---
# 白盒加密分析与攻击

> **先说结论**：白盒密码学的公开现状是——**所有经典白盒实现都已被攻破**（AES/DES/SM4 皆然）。
> 攻击不需要先把代码逆向读懂，靠的是 **DCA（差分计算分析）** 和 **DFA（差分故障分析）** 这两类自动化手段。
> 这是本章最重要的认知：**别一头扎进查表逻辑里手读，先上 DCA。**

## 何时使用

- 四代保护：`strings` 几乎无明文、关键运算看不出标准 AES/SM4 结构
- 出现巨大的常量查找表（几 KB 到几百 KB）参与运算
- 逆向出一个"加密函数"但内部全是查表 + XOR + 置换，没有 S-box/AES 轮常量
- DRM / Widevine / 支付 SDK / 白盒密钥保护

---

## 1. 先区分三件不同的事（别一上来就喊白盒）

| 现象 | 是什么 | 走哪 |
|---|---|---|
| 常量字符串/密钥被异或或 AES 加密，运行时解密 | **常量加密** | `06-ollvm-deobfuscation` 第 4 节（字符串解密） |
| 标准 AES/SM4 但密钥藏在运行时派生/混淆里 | **密钥隐藏** | 正常逆向找密钥 |
| 算法结构被拆成网络化随机双射查找表，密钥融进表里 | **白盒实现** | 本章 |

### 白盒的硬判据

- 存在**多个大表**（白盒 AES 典型：8 个以上 256×4 或更大表；白盒 SM4 类似）
- 每个表项是**看似随机的 32 位值**，熵接近满值
- **找不到 S-box 常量**（AES `63 7C 77 7B F2 6B 6F C5`；SM4 `D6 90 E9 FE CC E1 3D B7`）
- **找不到轮常量**（AES `01 02 04 08 10 20 40 80 1B 36`；SM4 FK `A3B1BAC6`）
- 表与表之间有 XOR / 混合的"编码"连接（外部编码 / 内部编码）

```bash
# 快速看有没有大表 + 高熵区段
python3 - <<'PY'
import math
from collections import Counter
b = open("libtarget.so","rb").read()
def ent(x):
    if not x: return 0.0
    c=Counter(x); N=len(x)
    return -sum(v/N*math.log2(v/N) for v in c.values())
win, step = 4096, 2048
hot=[]
for i in range(0, max(0,len(b)-win), step):
    e=ent(b[i:i+win])
    if e>7.6: hot.append((i,e))
print(f"高熵窗口 {len(hot)} 个，前 10：")
for i,e in hot[:10]: print(f"  0x{i:x}  entropy={e:.2f}")
PY
```

---

## 2. 白盒 AES 的结构（Chow 方案，需懂这个才能攻击）

理解结构是为了知道"故障该注在哪"：

```
标准 AES-128 的 10 轮被拆成"查表网络"：

Round 1..9:  AddRoundKey → SubBytes → ShiftRows → MixColumns
               ↓ 合并
             每轮变成 16 个查表（T-box）+ 若干 XOR

Chow 白盒的关键改动：
1. T-box 里直接嵌入密钥（SubBytes + AddRoundKey 合并）
2. ShiftRows/MixColumns 被吸收进表的索引与 XOR
3. 加 输入编码 E 和 输出编码 E⁻¹（随机双射，防止 code-lifting）
4. 内部加非线性编码（internal encodings），把中间值搅乱
5. 用 mixed bijections 把编码的边界抹掉
```

**攻击者视角的三类目标**：

| 目标 | 手段 | 需要什么 |
|---|---|---|
| 拿密钥 | DCA / DFA / BGE | 能反复执行（DCA/DFA）；或能提表（BGE） |
| 复刻加密器 | 表抽取 + 数据流重建 | 静态拿到全部表 |
| 绕过校验 | 直接 hook 输出 | 能改内存 |

---

## 3. DCA — 差分计算分析（**首选，不需要逆向**）

> 出处：Bos, Hubain, Michiels, Teuwen, *"Differential Computation Analysis: Hiding Your White-Box Designs is Not Enough"*, CHES 2016.

### 3.1 原理

DCA 是 **DPA（差分功耗分析）的软件对应物**。区别只在"观测什么"：

| | DPA（硬件） | DCA（软件/白盒） |
|---|---|---|
| 观测量 | 功耗曲线 | **内存访问地址 / 执行 trace** |
| 采集方式 | 示波器 | 调试器 / 模拟器 / DBI |
| 相关性 | 功耗 ↔ 假设中间值 | 访问地址 ↔ 假设中间值 |

核心：白盒把密钥藏进表里，但**表的索引仍然依赖密钥**。所以"访问了哪一行表"泄漏了中间值信息。

### 3.2 攻击流程

```
1. 选一个中间值（通常是第一轮 SubBytes 的输出，或最后一轮 S-box 输入）
2. 对每个密钥猜测 k（8 位 → 256 个猜测）：
     a. 用猜测 k 算出每个明文对应的假设中间值 v = S(plaintext_byte ^ k)
     b. 把 v 按汉明重量（或某一位）分成两类（0 组 / 1 组）
3. 采集 N 条 trace（N 通常几千到几万）：
     每条 trace 记录"执行过程中访问过哪些地址"（或地址的集合/序列）
4. 对每个地址、每个猜测，计算分组间的差异（t 检验 / 相关系数）
5. 正确猜测会在某个地址处出现显著尖峰（其余猜测是噪声）
6. 逐字节重复 → 拼出完整密钥
```

### 3.3 采集 trace 的三种方式

| 方式 | 怎么做 | 适用 |
|---|---|---|
| **调试器单步记录**（最准） | 在目标函数内逐指令记录 PC/地址 | 样本小、可调试 |
| **DBI（Pin/DynamoRIO/QEMU）** | 只记录"内存读地址"序列 | 通用，速度快 |
| **模拟器（Unicorn/Qiling）** | 跑起来记录所有读地址 | 无需真机，可控 |
| **白盒自带接口** | 只记录表索引值 | 最省，但要能插桩 |

最小可用的 trace 格式（一行一个事件）：

```
run_id, input_plaintext, seq, access_type(read/write), address, pc
```

### 3.4 可运行的 DCA 骨架

见 `_scripts/whitebox_dca.py`。用法：

```bash
# 1) 用模拟器/调试器导出 trace（每行: addr）
python3 _scripts/whitebox_dca.py --traces traces/ --plaintexts pts.txt --byte 0
# 2) 输出每个猜测的相关系数排序，第一名即候选密钥字节
```

**先验证脚本本身是对的**（合成一个「正确密钥 = 0x5A」的假白盒，看能不能恢复出来）：

```bash
python3 _scripts/dca_selftest.py
# 期望输出：高置信度候选: 密钥字节猜测 0x5a (corr=...)
```

实测输出（本机）：

```
[*] 地址并集 207 个
[+] Top 候选（相关系数 / 密钥猜测 / 触发地址）:
    0x5a  corr=0.2748  addr=0x1209
    0x1f  corr=0.1511  addr=0x130d
    0xaf  corr=0.1471  addr=0x120e
[OK] 高置信度候选: 密钥字节猜测 0x5a (corr=0.2748, addr=0x1209)
提醒：换一批独立 trace 复核仍居首，才可认定该字节。
```

**相关系数怎么读**：

| 相关系数 | 含义 | 处置 |
|---|---|---|
| > 0.25 且明显高于第二名 | 强候选 | 换一批独立 trace 复核，仍居首才认定 |
| 0.10 ~ 0.25 | 弱信号 | 加大样本量（trace 数 × 2 以上）再看 |
| 全部 < 0.10 | 没信号 | 地址选错了（不是第一轮 Sbox 查表）、或实现有掩码、或 trace 采的是缓存而非内存地址 |

最后那句「换一批独立 trace 复核仍居首」不是客套——单批 trace 的相关系数噪声可能偶然居首，
用独立样本复核是排除偶然的唯一手段。

### 3.5 对抗措施与破解

| 防御 | 说明 | 破解思路 |
|---|---|---|
| 内部编码 | 中间值被随机双射打乱 | DCA 只依赖**地址**，编码改不了索引的依赖关系 → 通常仍有效 |
| 表地址随机化 / 混淆 | 打乱表布局 | 先静态恢复布局映射，再归一化 trace |
| 掩码（Masking） | 中间值加随机掩码 | 升到二阶 DCA（用两组地址的联合统计） |
| trace 加噪 | 插入假访问 | 增大样本量；或只保留与输入相关的地址 |

> **外部编码（External Encoding）是 DCA 的历史性防线**：CHES 2016 那篇论文明确指出，
> 有实现用外部编码声称"我们因此没法提取密钥"——但论文证明**外部编码挡不住 DCA**。
> 因为编码只作用于输入输出，中间表的索引依赖没变。

---

## 4. DFA — 差分故障分析（输出被编码时最强的路）

> 出处：Amadori, Michiels, Roelse, *"A DFA Attack on White-Box Implementations of AES with External Encodings"*, WhibOx 2019 / SAC 2019.

### 4.1 为什么需要 DFA

外部编码把输出变成 `E⁻¹(真实密文)`，你看到的不是真密文，DCA 的相关性会被削弱。
**但故障的"扩散形状"不受外部编码影响**——这就是 DFA 的价值。

### 4.2 攻击模型（WhibOx 2019 的假设，很宽松）

```
1. 不需要逆向：可以完全当黑盒
2. 操作可能不对齐：不需要精确定位到某个表
3. 只需满足：对某个 S-box 的输入 x，存在至少一个位置能在单次执行里
   把 x 改成任意 256 个可能值之一
4. 允许内部编码、掩码、嵌入
5. 攻击者能以较高概率猜出某个 S-box 的位置
   （例如：观察 4 个输出字节是否被改动）
```

### 4.3 攻击步骤（五步）

```
Step 1  预计算：在第 9 轮注入故障
        用 DFA 建立方程组（g_i⁻¹ 含外部编码 E_i⁻¹）：
            g0⁻¹(x0) ⊕ g0⁻¹(X0) = 2·( g1⁻¹(x1) ⊕ g1⁻¹(X1) )
            g2⁻¹(x2) ⊕ g2⁻¹(X2) =    ( g1⁻¹(x1) ⊕ g1⁻¹(X1) )
            g3⁻¹(x3) ⊕ g3⁻¹(X3) = 3·( g1⁻¹(x1) ⊕ g1⁻¹(X1) )
        其中 g_i⁻¹(x) = S⁻¹( E_i⁻¹(x) ⊕ k_i )

Step 2  把第 9 轮输出恢复到"仿射比特函数"层面
        用 BGE 的定理：若已知 g_i∘(g_i⁻¹(·)·系数)，可推出未知仿射函数

Step 3  恢复到"仿射字节函数"层面
        γ 是已知常数（由 MixColumns 系数派生：2、1、3）
        γ 本身未知但**可计算**（用特征值判定）

Step 4  完整恢复第 9 轮 SubBytes 输出

Step 5  恢复第 8 轮密钥 → 反推主密钥
```

### 4.4 输入分箱（Bin）—— 实现细节里最容易踩的坑

要让方程组可解，需要对明文分组（bin）：

```
对每个输出字节 i，构造一个 bin M_i = { p0, p1, ..., p255 }，满足：
  1. 对 M_i 中所有 p，第 i 个密文输出字节**互不相同**（取遍 0..255）
  2. 同一列里另外两个下标对应的输出字节**保持固定**

例：M0 = { p0 … p255 }，其中
  p0   → c0   = (0x02, 0x34, 0x56, …)   ← 第 0 字节变化
  p1   → c1   = (0xf4, 0x34, 0x56, …)   ← 第 1、2 字节固定
  …
  p255 → c255 = (0xc6, 0x34, 0x56, …)
```

**第二个固定字节的作用**：不同明文的执行可能**不对齐**（故障落到了不同的 S-box）。
比较两个固定字节上的故障输出，就能判断"这两次注入是否打中了同一个 S-box"——
不需要知道是哪一个，只需要能对齐。这是整个攻击能自动化的关键。

### 4.5 故障注入手段（按环境能力）

| 环境 | 怎么注故障 | 说明 |
|---|---|---|
| 可改内存 | 改某次表查找的索引 / 改中间缓冲的一个字节 | 最直接 |
| 可改表 | 改表项内容 → 下次查找输出错值 | 需要先定位表 |
| 可插桩（Frida/DBI） | 在指定 PC 处把寄存器/内存翻一位 | 精准 |
| 纯黑盒（只能给输入） | 不适用 DFA | 改用 DCA |

### 4.6 工作量

论文给出的期望工作量：**主要开销约 2³² 次白盒执行**（对带外部编码的那一类）。
实践中若 S-box 位置可精确定位，能显著降低。

---

## 5. BGE 代数攻击（能提表时的正统方法）

> 出处：Billet, Gilbert, Ech-Chatillon, *"Cryptanalysis of a White Box AES Implementation"*, SAC 2004.

前提：**能完整提表**（静态拿到所有 T-box 与编码）。

```
1. 抽出一轮的表，构造 输入→输出 映射
2. 用代数方法消除内部编码（解出编码双射）
3. 得到不含编码的轮函数 → 恢复密钥
```

代价：需要完整表集 + 一定代数工作量，比 DCA/DFA 重。
现代实现加了内部编码后，纯 BGE 通常需要先做表对齐，实践中不如 DCA 快。

---

## 6. 表抽取与等价复刻（最稳的实战路线）

不拿密钥，直接把白盒当黑盒加密器**离线复刻**。多数工程目标要的是这个。

### 6.1 定位表

```
1. IDA 里按"引用次数 × 大小"排序数据段（或脚本统计）
2. 白盒表的典型形态：同一函数内多处引用、偏移是 4 或 8 的倍数、尺寸 2^n
3. 追索引来源：应是上一层输出的片段（这就是编码连接）
4. 记录：表基址、表项宽、表长、索引位宽、被哪些函数引用
```

表结构记录格式（后续一切的前提）：

```
table_id | base(RVA) | entry_width | entry_count | index_bits | 引用函数 | 输入编码 | 输出编码
```

### 6.2 复刻

```python
# 把表 dump 成数据文件，用 Python 重写查表逻辑
tables = {i: load(f"table_{i}.bin") for i in range(8)}

def wb_encrypt(block: bytes) -> bytes:
    state = list(block)
    for r in range(1, 10):
        state = round_lookup(state, tables, r)   # 按引用关系还原
    return bytes(apply_output_encoding(state))
```

### 6.3 验证

```bash
# 与真机逐输入比对，直到完全一致
for pt in test_vectors: 
    assert wb_encrypt(pt) == device_encrypt(pt)
```

> 这条路产出「能离线算的等价实现」，**不含密钥**。工程上往往够用。

---

## 7. 白盒 SM4（国内加固常见）

结构与白盒 AES 同类，差异点：

| 项 | 白盒 AES | 白盒 SM4 |
|---|---|---|
| 轮函数 | SubBytes + ShiftRows + MixColumns | 合成置换 T = τ(L(·)) |
| 表数 | 8+ 大表 | 4 个 T-box（每个 256×32）+ 编码表 |
| 轮常量 | 无（密钥调度用 Rcon） | FK `A3B1BAC6`、CK 固定 |
| 攻击 | DCA / DFA / BGE 通用 | 同上，DFA 关注第 31 轮 |

国密白盒多用于政企 App 的通信加密，`libsgmain`（阿里）、`libtup`（腾讯）里都有变体。

---

## 8. 工具与参考

| 工具 | 用途 |
|---|---|
| **Tracer grinder / Daredevil** | 采集 trace 做 DCA |
| **Pin / DynamoRIO / QEMU** | 通用 trace 采集 |
| **Unicorn / Qiling** | 模拟执行采 trace（免真机） |
| **Rumba / deadpool** | 白盒 DFA 自动化框架（学术） |
| **angr** | 表语义求解、路径约束 |
| IDA + 自定义 IDAPython | 表定位与结构重建 |

### 必读文献

1. Chow et al., *"White-Box Cryptography and an AES Implementation"*, SAC 2002 — 白盒原始设计
2. Billet, Gilbert, Ech-Chatillon, *"Cryptanalysis of a White Box AES Implementation"*, SAC 2004 — BGE 攻击
3. Bos, Hubain, Michiels, Teuwen, *"Differential Computation Analysis: Hiding Your White-Box Designs is Not Enough"*, CHES 2016 — **DCA（必读）**
4. Amadori, Michiels, Roelse, *"A Differential Fault Attack on White-box Implementations of AES with External Encodings"*, WhibOx 2019 / SAC 2019 — **DFA 打外部编码**
5. Rivain, Wang, *"Analysis and Improvement of Differential Computation Attacks against Internally-Encoded White-Box Implementations"*, TCHES 2019
6. Goubin, Paillier, Rivain, Wang, *"How to reveal the secrets of an obscure white-box implementation"*, J. Cryptographic Engineering 2020
7. Biryukov, Udovenko, *"Attacks and Countermeasures for White-box Designs"*, ASIACRYPT 2018
8. Biryukov, Lambin, Udovenko, *"Cryptanalysis of ARX-based White-box Implementations"*, TCHES 2023

---

## 9. 实战决策树

```
判定是白盒（大表 + 无 S-box 常量 + 高熵）？
│
├─ 能反复执行 + 能采 trace（调试器/DBI/模拟器）
│   └─ ✅ 首选 DCA：不需要逆向，几千~几万条 trace 出密钥
│        └─ 失败？外部编码强 → 转 DFA
│
├─ 能注入故障（改内存/改表/插桩翻位）
│   └─ ✅ DFA：外部编码打不挡，注意输入分箱与对齐
│
├─ 能完整提表（静态可达）
│   ├─ 只想复刻 → 表抽取 + 数据流重建 + 逐输入比对
│   └─ 想要密钥 → BGE（工作量大，一般不如 DCA）
│
└─ 只能给输入输出（纯黑盒）
    └─ 只能表抽取复刻；拿不到密钥
```

---

## 10. 与其它层的顺序（搞反会白干）

| 前置条件 | 需要先完成 |
|---|---|
| 反调试没过，白盒根本跑不起来 | `02-anti-debug` |
| so 被 OLLVM 包着，表定位不到 | `06-ollvm-deobfuscation` |
| 表和 handler 混在一起，先判是不是 VMP | `07-vmp-devirtualization` |
| 白盒只是 Java 层的 native 方法 | 先 `05-dex-rebuild` 拿 dex 上下文 |

**顺序**：反调试 → OLLVM 还原 → 判 VMP/白盒 → 白盒攻击。

---

## 11. 完成判据

- [ ] 写明「是白盒 / 常量加密 / 密钥隐藏」的判定依据（表数、熵、无 S-box 常量）
- [ ] 表结构表（base / 宽度 / 长度 / 索引位宽 / 引用函数）已记录
- [ ] 选定攻击路线并写明前提（DCA 需 trace；DFA 需故障注入；BGE 需完整表集）
- [ ] trace 或故障样本已落盘，样本量与格式记录在案
- [ ] 若产出等价实现：**逐输入比对通过**，且说明不含密钥
- [ ] 若恢复密钥：用标准算法重现同一密文作为验证
- [ ] 未把「没找到 S-box 常量」直接当白盒（也可能是自定义算法）
