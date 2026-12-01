---
name: android-anti-debug
description: 中文触发：反调试绕过、反 Hook、反模拟器、Frida 检测、ptrace、TracerPid、Root 检测、反调试矩阵 ｜ Android + 原生二进制反调试/反 Hook/反模拟器/反调试后的完整对抗：检测点枚举、跨平台检测矩阵、可运行绕过脚本、逐层验证方法。用于加固壳、so 保护、Frida 被检测、进程被杀的场合。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [反调试, 反Hook, 反模拟器, Frida检测, ptrace, TracerPid, Root检测]
---
# 反调试 / 反 Hook / 反模拟器对抗

> 这类保护不是"一个开关"，是**多层叠加**：Java 层 + native 层 + 内核层 + 时序层 + 完整性层。
> 打法固定：**先枚举全部检测点 → 按层分类 → 按覆盖率排序绕过 → 用 exit 断点验证有没有漏。**

## 何时使用

- Frida 一 attach 进程就死 / 行为异常
- 加固壳在模拟器或 root 设备上直接退出
- so 里有反调试但不知道在哪一层
- 需要一份「检测点 × 绕过方法 × 工具」的对照表

---

## 1. 检测点枚举（不枚举就盲打，必漏）

```bash
# so 层特征串
strings -a lib/arm64-v8a/*.so | grep -Ei 'frida|gum|magisk|xposed|substrate|tracerpid|ptrace|qemu|goldfish|emulator|ro\.kernel\.qemu|/proc/self/maps|isDebuggerConnected|android_server|gdb|gdbserver' | sort -u

# Java 层
jadx -d out target.apk --no-res >/dev/null 2>&1
grep -rn --include=*.java -Ei 'isDebuggerConnected|Debug\.|getTracerPid|frida|Xposed|RootBeer|SafetyNet|PlayIntegrity|emulator|isEmulator' out/sources | head -40

# 端口/进程痕迹（运行时）
adb shell "ps -A | grep -Ei 'frida|gdbserver|magisk'"
adb shell "cat /proc/net/tcp | grep -i ':69A6'"   # 27042 = 0x69A6
```

---

## 2. 检测矩阵（按层分类，含可靠度与绕过）

### 2.1 Android / Linux 层

| # | 检测手法 | 判据 | 可靠度 | 绕过 |
|---|---|---|---|---|
| L1 | `ptrace(PTRACE_TRACEME)` | 已被跟踪则返回 -1 | 高 | hook 返回 0 / 内核 hook syscall |
| L2 | `/proc/self/status` 的 `TracerPid` | 非 0 = 被调试 | 高 | hook `read` 改写缓冲；FUSE 覆盖 |
| L3 | `/proc/self/maps` 扫 `frida`/`gum-`/`linjector` | 命中即退出 | 中 | 改名 gadget / hook `fopen` 过滤行 |
| L4 | 端口 27042 / 27043 探测 | frida-server 默认端口 | 中 | 改端口 + 改名二进制（hluda） |
| L5 | 直接 `svc #0` 调 syscall | 绕过 libc hook | 高 | 只能 inline hook 汇编层或内核 hook |
| L6 | 时序检测（两次 clock 差） | 单步/断点造成大延迟 | 中 | hook 时钟源返回受控值；patch 比较分支 |
| L7 | 反 Hook 扫描（比对函数头字节） | `libc` 前 8 字节被改 | 中 | 用 PLT/GOT hook 或内核 hook，别改函数入口 |
| L8 | `fork` + 子进程 ptrace 父进程 | 外部调试器占用则子进程 attach 失败 | 高 | patch fork / 同时调试两进程 / 杀 watchdog 子进程 |
| L9 | `SIGTRAP` 自陷 | 调试器吞掉信号 → 处理函数不执行 | 高 | GDB：`handle SIGTRAP nostop pass` |
| L10 | `prctl(PR_SET_DUMPABLE, 0)` | 阻止后续 attach | 中 | hook `prctl` 保持 dumpable |
| L11 | 断点扫描（找 0xCC） | 扫 `.text` 找 INT3 | 中 | 只用硬件断点 |

### 2.2 Java / ART 层

| # | 检测手法 | 绕过 |
|---|---|---|
| J1 | `Debug.isDebuggerConnected()` / `waitingForDebugger()` | hook 返回 false |
| J2 | `SystemProperties.get("ro.kernel.qemu"/"ro.debuggable")` | hook 返回假值 |
| J3 | `Build.FINGERPRINT` / `Build.MODEL` 含 generic/sdk | hook `Build` 字段 |
| J4 | `File.exists("/system/app/Superuser.apk")`、`su` 路径 | hook `File.exists` 黑名单过滤 |
| J5 | `Runtime.exec("su")` | hook `Runtime.exec` 拦截 |
| J6 | `PackageManager` 查 Magisk / Xposed 包名 | hook 返回空列表 |
| J7 | 传感器数量 / 电话状态（模拟器） | hook `SensorManager` / `TelephonyManager` |
| J8 | SafetyNet / Play Integrity | Magisk DenyList + Shamiko / Zygisk 隐藏 |
| J9 | 签名校验（重打包后签名变了） | patch 校验函数返回 true，或保持原签名 |
| J10 | 完整性自校验（hash `.text`/dex） | patch 预期 hash 或 hook 校验函数 |

### 2.3 反模拟器专项

| 检测 | 绕过 |
|---|---|
| `ro.kernel.qemu=1`、`goldfish` 硬件 | hook 系统属性 + Build |
| CPUID hypervisor bit（x86 模拟器） | 真机优先；或 patch 检测分支 |
| MAC 前缀（08:00:27 / 00:0C:29 / 00:15:5D） | 改 MAC |
| 传感器/摄像头数量异常 | hook 枚举返回值 |
| 时序（CPUID 造成 VM exit 慢） | 真机优先 |

---

## 3. 可运行绕过脚本

见 `_scripts/anti_anti.js`。覆盖：

- native：`ptrace` / `kill` 置 0，`read` 改写 `TracerPid`
- Java：`Debug.*`、`SystemProperties.get`、`File.exists` 黑名单、`Runtime.exec`
- 开关式：`fopen` 全局 hook 默认关闭（会破文件读取），按目标实际检测点开

```bash
frida -U -f com.target.app -l _scripts/anti_anti.js --no-pause
```

### 环境侧（按需，不默认全开）

```bash
# frida-server 改名 + 非默认端口
adb push frida-server /data/local/tmp/fs
adb shell "chmod 755 /data/local/tmp/fs && su -c '/data/local/tmp/fs -l 0.0.0.0:6666 &'"
adb forward tcp:6666 tcp:6666
frida -H 127.0.0.1:6666 -f com.target.app -l anti_anti.js

# 内核层 hook（对 svc 直调、maps 扫描类检测最有效）
# 走 KernelPatch / KPM 路线，见 rev-kernel 类工具
```

---

## 4. 系统性打法（顺序不能乱）

```
Step 1  枚举：跑第 1 节命令，列出全部检测点（不要边发现边猜）
Step 2  分类：每条落到 L* / J* 编号，标注可靠度
Step 3  按覆盖率排序绕过：
          3.1 自动化层（hook 脚本一次全覆盖）——约 80%
          3.2 早期执行层（JNI_OnLoad / .init_array / constructor）——+10%
          3.3 自定义检测（Frida 单个 hook / 二进制 patch）——+8%
          3.4 多进程 / 内核层（双进程调试 / 内核 hook）——+2%
Step 4  验证完整性：
          在 exit / _exit / abort / kill 上设断点
          命中 = 有漏，从该调用点回溯到检测分支
Step 5  固化：
          能 patch 的 patch 成永久绕过，别每次靠脚本
```

### constructor 早期检测的定位法

```bash
# 看 so 的 init_array 有几个构造函数，逐个下断
readelf -x .init_array libtarget.so
# Frida：枚举并在各 constructor 入口打日志，找出"在它之后进程就死"的那个
```

---

### 4.5 按崩溃阶段定位的检测类型决策树

上面是"有哪些检测"，这棵树的用途是反过来——**看到程序怎么死，直接定位是哪类检测**，
不用从头把所有检测点试一遍。这是实战里最省时间的一段。

```
程序在调试器下退出/崩溃？
│
├─ 在 main 之前就崩
│  └─ 构造函数 / 线程库早期检测（init_array、.ctors）
│     └─ 调试器里开 TLS callback 断点，逐个 constructor 下断
│        （Android so 对应 init_array，见本技能「constructor 早期检测的定位法」）
│
├─ 一启动就崩
│  ├─ Linux/Android：ptrace(PTRACE_TRACEME) 自调试
│  │  └─ LD_PRELOAD hook ptrace，或直接 NOP 掉调用
│  ├─ Java 层：Debug.isDebuggerConnected
│  │  └─ hook 恒返回 false，或 patch smali
│  └─ Windows：IsDebuggerPresent / PEB.BeingDebugged
│     └─ ScyllaHide 或手动 patch PEB 标志
│
├─ 跑一会儿才崩
│  ├─ 崩溃点固定 → API 型检测
│  │  ├─ NtQueryInformationProcess → hook 返回值
│  │  ├─ /proc/self/status → 过滤 TracerPid 行
│  │  ├─ /proc/self/maps → 过滤 frida/xposed 特征库名
│  │  └─ 硬件断点检测 → hook GetThreadContext / ptrace(GETREGS)
│  ├─ 崩溃点不固定 → 时间型检测
│  │  └─ hook rdtsc / clock_gettime / QueryPerformanceCounter
│  └─ 一下断点就崩 → 异常型检测
│     ├─ INT 2D / INT 3 / UD2 → 在 VEH/信号处理器里正确接管
│     └─ SIGTRAP → GDB: handle SIGTRAP pass/nostop
│
├─ 调试器静默失去控制
│  └─ ThreadHideFromDebugger（Windows）
│     └─ hook NtSetInformationThread
│
├─ 子进程检测并杀死父进程
│  └─ fork + ptrace 自调试（Linux）
│     └─ patch fork()，或父子进程都挂 hook
│
└─ 基础绕过都上了还被检测
   └─ 多层 / 自定义检测
      ├─ Frida 全面 API hook（一次挂全，别逐个试）
      ├─ 全模拟 Qiling / unidbg（绕开真机检测面）
      └─ 在所有 exit/abort/exitProcess 上下断，反向回溯找漏掉的那条检测
```

**两条最值钱的根据地**：

1. **`exit` 断点是万能兜底**。不管哪种检测，最终都要走到退出。
   在 `exit` / `abort` / `ExitProcess` 上下断，崩了就停在这，
   从调用栈往回追，一眼看到是哪条检测触发的——比猜测快得多。
   这也正是本节「完成判据」里"exit 断点无意外命中"那条的依据。

2. **绕过有先后顺序**：先上通用工具（ScyllaHide / LD_PRELOAD / 改 frida-server 名字，
   一次覆盖 80% 的检测），再处理 TLS/init_array 早期检测，
   最后才逐个 patch 自定义检测。**顺序反了会做大量无用功**——
   你手动 patch 了十几个检测点，结果通用工具一条命令就能全覆盖。

> 关于"哪些检测我没绕"：诚实标注比假装全覆盖重要。
> 一个 App 有 20 条检测、你绕了 18 条但业务动作能跑通，就写清楚剩下 2 条是什么、
> 为什么不影响目标动作。接手人据此判断要不要继续。

---

## 5. 完成判据

- [ ] 检测点已编号成表，不是"试了能用"
- [ ] 绕过脚本能让进程**稳定存活**并完成目标动作（不是"偶尔不崩"）
- [ ] `exit` 断点无意外命中
- [ ] 已记录的永久 patch 点（若做了）可复现
- [ ] 说明清哪些检测点是**没绕过**的（诚实标注，别假装全覆盖）
