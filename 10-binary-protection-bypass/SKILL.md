---
name: binary-protection-bypass
description: 中文触发：保护机制绕过、ASLR、PIE、NX、DEP、Canary、RELRO、FORTIFY、CET、MTE、checksec、栈溢出利用 ｜ ELF/PE 二进制保护机制的识别与绕过矩阵：每种防护配「所需原语 + 绕过手段 + 成功率 + 组合效应」，含 FORTIFY 的 %n 绕过、CET 影子栈、ARM MTE。面向 CTF pwn 与真实漏洞验证。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: pwn
triggers: [ASLR, PIE, NX, Canary, RELRO, FORTIFY, CET, MTE, 保护机制]
---
# 二进制保护机制识别与绕过

> 先识别，再谈绕过。**多种保护叠加时是组合效应，不是简单相加**——单看某一条会得出错误结论。

## 何时使用

- CTF pwn 拿到 ELF 不知道有哪些防护
- 漏洞验证需要确定「能不能利用、需要什么原语」
- 看到 `checksec` 输出但不知道哪些组合是致命的

---

## 1. 识别

```bash
# 一键总览（PE/ELF 通用）：格式 / 位数 / PIE / 节熵 / 框架指纹 / JNI 注册方式
python3 _scripts/protect_scan.py ./target --json scan.json

# 逐项精查（有 checksec 时优先用）
checksec --file=./target
readelf -h ./target | grep Type          # DYN = PIE
readelf -lW ./target | grep GNU_STACK    # RWE = 可执行栈
readelf -d ./target | grep -E 'BIND_NOW|FLAGS'
readelf -sW ./target | grep __stack_chk_fail
readelf -sW ./target | grep -E '__printf_chk|__memcpy_chk'   # FORTIFY
```

`protect_scan.py` 一次给出下面这些字段，省掉逐条 grep：

| 字段 | 含义 |
|---|---|
| `format` / `arch` / `pie` | ELF/PE、AArch64/x86-64、是否 PIE |
| `entropy` | 全文件熵，>7.2 提示加壳/加密 |
| `framework_hits` | LSPlant / Dobby / Xposed / UPX / Themida / ASPack / OLLVM-Hikari / anti-debug 命中数 |
| `jni_register` | `static(Java_*)` / `dynamic(RegisterNatives)` / `unknown` —— **决定用符号定位还是回查方法名** |
| `jni_sample` | 命中的 `Java_*` 符号样本（静态注册时直接给你类名方法名） |
| `next` | 建议下一棒技能 |

PE 场景额外给 `import_dlls` / `import_funcs` / `.NET` 判定（需 `pip install pefile`，缺依赖时明确报缺什么）。

| 防护 | 判定方式 |
|---|---|
| ASLR | 系统级：`/proc/sys/kernel/randomize_va_space` |
| PIE | ELF type = `DYN` 且 load base 随机 |
| NX | `GNU_STACK` 无 `E` 位 |
| Canary | 存在 `__stack_chk_fail` 符号 |
| Partial RELRO | 有 `GNU_RELRO` 段，无 `BIND_NOW` |
| Full RELRO | `BIND_NOW` + `GNU_RELRO` |
| FORTIFY | 有 `__printf_chk` / `__memcpy_chk` 等 `_chk` 函数 |
| CET | 存在 shadow stack（`GNU_PROPERTY_X86_FEATURE_1_SHSTK`） |
| MTE（ARM） | 存在 `GNU_PROPERTY_AARCH64_FEATURE_1_BTI/MTE` |

---

## 2. 绕过矩阵

### 2.1 ASLR

| 手段 | 所需原语 | 成功率 | 备注 |
|---|---|---|---|
| 格式化串泄漏 | `printf(user_input)` | 100% | `%N$p` 泄栈/libc/heap |
| OOB 读 | 越界读 | 100% | 读相邻指针 |
| UAF 读 | 释放后读 | 100% | 读 fd/bk → libc/heap |
| 暴力猜 | 可重试 | 32 位约 1/4096 | 64 位 28 位熵，不可行 |
| 部分覆盖 | 1-2 字节写 | 每半字节 1/16 | 页内偏移 12 位固定 |
| ret2dlresolve | 栈溢出 + 可写区 | 100% | 不需要知道 ASLR |
| SROP | 栈溢出 + sigreturn | 100% | 一次性设满寄存器 |
| 返回 PLT | 栈溢出 | 100% | 无 PIE 时 PLT 地址固定 |
| 栈逐字节读 | fork server + 崩溃 oracle | 100% | 子进程里逐字节试 |

### 2.2 PIE

| 手段 | 所需原语 | 备注 |
|---|---|---|
| 泄漏 .text 指针 | 从栈读返回地址 | PIE base = addr - offset |
| 部分覆盖 | 1-2 字节溢出 | 末 12 位固定 |
| BROP | fork server + 崩溃探测 | 盲打，无需二进制 |
| 相对寻址 | 已知两对象偏移 | 二进制内部引用 |

### 2.3 NX / DEP

| 手段 | 需要的 gadget |
|---|---|
| ROP | `pop reg; ret` |
| ret2libc | `pop rdi; ret`（64 位） |
| ret2csu | `__libc_csu_init`（缺 `pop rdx` 时用） |
| SROP | `syscall; ret` + sigreturn |
| mprotect 链 | `pop rdi/rsi/rdx; ret` → 页改 RWX |
| JIT spray | 有 JIT 引擎即可 |

### 2.4 Canary

| 手段 | 前提 |
|---|---|
| 格式化串泄漏 | canary 在返回地址前 |
| 暴力猜 | fork server，子进程 canary 相同（64 位约 7×256 次） |
| 栈逐字节读 | 覆盖 null 字节 + 依赖报错输出 |
| 覆盖 TLS 源 | 大溢出够到 `fs:[0x28]` |
| 打 `__stack_chk_fail` GOT | Partial RELRO + 可写 |
| 完全避开栈 | 走堆漏洞 |

### 2.5 RELRO

| 等级 | 可写目标 | 绕过 |
|---|---|---|
| None | `.got` `.got.plt` `.dynamic` | 直接覆写 GOT |
| Partial | `.got.plt` 懒绑定项 | 覆写未解析函数的 GOT |
| Full | GOT 全不可写 | 转 2.6 的替代目标表 |

### 2.6 Full RELRO 下的替代目标

| 目标 | glibc | 需要知道 | 大小 | 触发 |
|---|---|---|---|---|
| `__malloc_hook` | < 2.34 | libc base | 8B | 任意 malloc |
| `__free_hook` | < 2.34 | libc base | 8B | 任意 free |
| `__realloc_hook` | < 2.34 | libc base | 8B | 任意 realloc |
| `_IO_list_all` | 任意 | libc base | 8B | exit/abort |
| `_IO_FILE` vtable | 任意 | libc + heap | 8B + 假 vtable | IO 操作/exit |
| `__exit_funcs` | 任意 | libc + pointer guard | 8B（带 mangling） | exit() |
| `TLS_dtor_list` | ≥ 2.34 | TLS + pointer guard | 8B（带 mangling） | 线程/进程退出 |
| `.fini_array` | 若可写 | 二进制 base | 8B | 正常退出 |
| `_dl_fini` link_map | 任意 | ld.so base | 多字段 | exit() |
| 栈返回地址 | 总是 | 栈地址 | 8B | 函数返回 |

### 2.7 FORTIFY_SOURCE

`-D_FORTIFY_SOURCE=2` 加了长度检查和格式串限制。

| 限制 | 绕过 |
|---|---|
| 位置参数 `%N$n` 被 `__printf_chk` 禁 | 用**非位置参数**的顺序 `%n`，或 `%hn` 链精确计数 |
| 精确字节数难算 | 先打印到目标字节数再 `%hn` |
| 目标函数被加固 | 用 ROP 找 libc 里未加固的 `printf` |

```c
// %1$n 被拦，但顺序 %n 可能仍可用：
printf("%100c%n", 'A', &target);            // 写 100
// 精确多字节：拆成 %hn 两段
printf("%<low>c%hn%<high-low>c%hn", ...);
```

> 注意：`%n` 在现代 glibc + FORTIFY 下常常整体被禁，实测为准，不要假设一定可用。

### 2.8 CET（影子栈）

Intel CET 两个机制：

| 机制 | 作用 | 绕过 |
|---|---|---|
| Shadow Stack（SHSTK） | 返回地址双份，`ret` 时比对 | 破坏两者的**一致性**而不是只改一个：先用写原语改影子栈，或用不涉及 `ret` 的控制流（`call` 目标覆盖、JOP/COOP） |
| IBT（间接分支跟踪） | 间接跳转目标必须以 `endbr64` 开头 | 只跳到 `endbr64` 地址（gadget 筛选加一条规则） |

**关键**：CET + Full RELRO 叠加 → ROP 与 GOT 双双封死 → 转向**数据攻击**（改函数指针、改长度、改状态机）。

### 2.9 ARM MTE

| 机制 | 作用 | 绕过 |
|---|---|---|
| MTE | 指针带 tag，访问时校验 | tag 泄露（`irg`/`addg` 附近或内存泄漏）+ 用同 tag 的指针访问；或找未打 tag 的路径 |
| BTI | 类似 IBT | 跳 `bti c` / `bti j` 地址 |

---

## 3. 组合效应（最容易被忽略）

| A | B | 联合效果 |
|---|---|---|
| ASLR | PIE | 代码与数据都随机 → 需要两次泄漏（或用相对偏移） |
| Full RELRO | glibc ≥ 2.34 | GOT + hook 全无 → 只剩 `_IO_FILE` / `exit_funcs` |
| Canary | ASLR | 必须先泄 canary 再泄 libc |
| NX | ASLR | 要 ROP 但 gadget 地址未知 → 先泄漏 |
| CET | Full RELRO | ROP + GOT 双封 → 数据攻击 |
| FORTIFY | Canary | 格式串受限 + 栈溢出被检出 → 走堆 |

---

## 4. 「我有什么 → 我缺什么」速查

| 手上有 | 想要 | 路径 |
|---|---|---|
| 只有格式化串 | RCE | 泄 canary + libc → 覆写 GOT(printf→system) |
| 只有栈溢出（无泄漏） | RCE | ret2dlresolve 或 SROP |
| 栈溢出 + 格式化串 | RCE | 全泄 → 经典 ROP |
| 只有堆溢出 | RCE | 堆利用 → 泄 libc → 覆写 hook/_IO_FILE |
| 只有 OOB 读 | 泄漏 | 读 GOT → libc；读栈 → canary + PIE |
| 任意写（无泄漏） | RCE | 部分覆盖 `.got.plt` 低位 → 跳到 win |
| 任意写 + libc 泄漏 | RCE | one_gadget 写 hook（<2.34）或 FSOP |

---

## 5. 典型场景组合

### 场景 A：NX + ASLR + Canary + Partial RELRO（常见 CTF）

```
1. 格式化串泄 canary
2. 格式化串 / puts@GOT 泄 libc
3. ROP：pop rdi → "/bin/sh" → system
4. 布局：[padding][canary][saved_rbp][ROP]
```

### 场景 B：NX + ASLR + Canary + Full RELRO + PIE（全开）

```
1. 格式化串多次：泄 canary + PIE base + libc base
2. GOT 不可写 → 目标 __malloc_hook 或 _IO_FILE
3. 第二次写：把目标地址写进去
4. 触发：malloc（hook）或 exit（FSOP）
```

### 场景 C：静态二进制 + NX + Canary + ASLR

```
1. 静态无 libc → 不能 ret2libc
2. 仍需泄 canary
3. SROP：sigreturn 设满寄存器 → execve("/bin/sh",0,0)
4. 或从大二进制里找足量 gadget 做 ROP
```

---

## 6. 编译开关对照（自建靶场用）

| 防护 | 开启 | 关闭 |
|---|---|---|
| Canary | `-fstack-protector-all` | `-fno-stack-protector` |
| NX | 默认 `-z noexecstack` | `-z execstack` |
| PIE | `-pie` | `-no-pie` |
| Partial RELRO | `-Wl,-z,relro` | `-Wl,-z,norelro` |
| Full RELRO | `-Wl,-z,relro,-z,now` | 去掉 `-z,now` |
| FORTIFY | `-D_FORTIFY_SOURCE=2 -O2` | 去掉 |
| CET | `-fcf-protection=full` | `-fcf-protection=none` |
| ASLR | `echo 2 > /proc/sys/kernel/randomize_va_space` | `echo 0 > ...` |

```bash
# 全关（本地靶场）
gcc -fno-stack-protector -z execstack -no-pie -Wl,-z,norelro -o vuln vuln.c
# 单进程关 ASLR
setarch $(uname -m) -R ./vuln
```

---

## 7. 决策树：从 checksec 输出直接走到绕过方案

前面是"每种防护怎么绕"，这棵树把整条路径串起来——**照着 checksec 的输出往下走就行**，
不用在十几种防护之间来回翻。这是 PC/pwn 场景的标准解题顺序。

```
二进制分析：先看 checksec 输出
│
├─ NX 关闭？
│  └─ 栈/堆上直接放 shellcode（最短路径）
│
├─ NX 开启（现代二进制标准情况）？
│  ├─ 需要代码执行 → ROP / ret2libc
│  │
│  ├─ Canary 开启？
│  │  ├─ 是 fork 型服务？ → 逐字节爆破（fork 不重新随机化 canary）
│  │  ├─ 有格式化字符串？ → %p 泄漏 canary
│  │  ├─ 堆漏洞？ → canary 不保护堆，直接打堆
│  │  └─ Partial RELRO？ → 覆写 __stack_chk_fail@GOT
│  │
│  ├─ PIE 开启？
│  │  ├─ 有格式化字符串？ → 泄漏 .text 地址 → 反推 PIE 基址
│  │  ├─ 部分覆写？ → 低 12 位固定（1/16 爆破）
│  │  └─ 越界读？ → 泄漏任意代码指针
│  │
│  ├─ ASLR 开启？
│  │  ├─ 有信息泄漏？ → 泄漏 libc 基址
│  │  ├─ 无泄漏？ → ret2dlresolve 或 SROP
│  │  ├─ 32 位？ → 可直接爆破（~4096 次）
│  │  └─ 只想调 PLT 函数？ → return-to-PLT（不需要 libc 基址）
│  │
│  ├─ RELRO 等级？
│  │  ├─ None / Partial → 直接覆写 GOT
│  │  └─ Full → 换目标：
│  │      ├─ glibc < 2.34  → __malloc_hook / __free_hook
│  │      ├─ glibc ≥ 2.34  → _IO_FILE / exit_funcs / TLS_dtor_list
│  │      ├─ .fini_array（若可写）
│  │      └─ 栈上返回地址
│  │
│  └─ FORTIFY_SOURCE？
│     ├─ 挡位置参数 %n → 用顺序 %n 或改打堆
│     └─ 挡加固函数溢出 → 找未加固的调用路径
│
├─ CET（影子栈）？
│  ├─ ROP 被挡 → data-only 攻击 / JOP
│  └─ ENDBR gadget 链
│
└─ MTE（ARM）？
   ├─ 1/16 概率爆破 tag
   └─ 保持在界内做相对越界写
```

### 7.1 两个高频卡点的补充

**ASLR 熵参考（x86-64 Linux）**——决定"能不能爆破"：

| 区域 | 熵（位） | 位置数 |
|---|---|---|
| Stack | 22 | ~4M |
| mmap / libc | 28 | ~256M |
| Heap (brk) | 13 | ~8K |
| PIE 二进制 | 28 | ~256M |

堆只有 13 位熵（~8K），所以堆地址相关的小范围爆破在 32 位或无 ASLR 场景可行；
而 libc 的 28 位熵决定了"无泄漏就别硬爆破 libc 基址"。

**FORTIFY_SOURCE 绕过要点**：

| 加固函数 | 限制 | 绕法 |
|---|---|---|
| `__printf_chk` | 禁止位置参数 `%n`（`%N$n`） | 用非位置 `%n` / `%hn` 链，精确控制字节数；或 ROP 到未加固的 printf |
| `__memcpy_chk` / `__strcpy_chk` | 检查目标缓冲区大小 | 改走堆溢出 |
| `__read_chk` | 读大小对照缓冲区检查 | 找未加固的读路径 |

```python
# __printf_chk 场景下：
# %1$n 被拦 → 用顺序 %n
# 先打印出精确字节数，再 %hn —— 必须算准
# 或者：在 binary/libc 里找没有 _chk 后缀的 printf，ROP 过去
```

---

## 8. 完成判据

- [ ] `checksec` 输出 + 每条防护的**独立验证**（不是只看工具结论）
- [ ] 写明「需要什么原语」而不是「大概能打」
- [ ] 组合效应评估过（尤其 Full RELRO + glibc ≥ 2.34、CET + Full RELRO）
- [ ] 绕过方案有本地或靶场实测
- [ ] 失败时写明卡在哪一条防护
