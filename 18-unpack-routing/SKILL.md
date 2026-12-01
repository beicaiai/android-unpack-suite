---
name: android-unpack-routing
description: 中文触发：脱壳路线、选哪个工具、脱壳方案对照、一代二代三代四代怎么选、脱壳工具对比、frida-dexdump vs FART vs BlackDex vs Youpk、成功率、脱壳失败排查 ｜ 脱壳路线总决策表：按代际与壳家族选工具、各工具优劣对比、成功率与代价、脱壳失败的系统排查顺序。是 01 判定之后的执行总纲。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [脱壳路线, 选哪个工具, 脱壳方案对照, 脱壳工具对比, 脱壳失败, frida-dexdump, FART, BlackDex, Youpk]
---
# 脱壳路线总决策

> 01 告诉你「是什么壳」，这一章告诉你「用哪个工具、为什么、失败怎么办」。
> **不要凭感觉挑工具**——选错的代价是白干半天。

## 何时使用

- 01 已经判出代际，但不确定用哪个工具
- 手上有多个脱壳工具，不知道该先试哪个
- 脱壳失败了，需要系统排查而不是瞎试
- 需要评估「这个壳值得花多少时间」

---

## 1. 工具对比总表

| 工具 | 形态 | 支持代际 | 需要 root | 抗 Frida 检测 | 产出质量 | 速度 |
|---|---|---|---|---|---|---|
| **frida-dexdump** | Python (Frida) | 一代 | 否* | ❌ 会被检测 | 中（可能碎） | 快 |
| **dex_scan.js（本包）** | Frida 脚本 | 一代 | 否* | ❌ | 中 | 快 |
| **panda-dex-dumper** | 原生 + adb | 一代 | **是**（ptrace） | ⚠️ 部分 | 好 | 中 |
| **FART** | 刷 ROM / Frida 版 | 一代 + 二代 | 是（刷机） | ✅ 强 | **最好**（全方法覆盖） | 慢 |
| **Youpk** | AOSP 改版 | 二代抽取 | 是（刷机） | ✅ 强 | 好 | 中 |
| **BlackDex** | APK（免 root） | 一代 + 二代 | 否 | ✅ 较好 | 中 | 慢 |
| **FRIDA-DEXDump (hluwa)** | Python | 一代 | 否* | ❌ | 好 | 快 |
| **内核注入（Akane/JDex2）** | 内核模块 | 一/二代 | 是（GKI 2.0） | ✅ **最强** | 好 | 中 |
| **unidbg 重放** | Java | 三代容器解密 | 否 | ✅ 完全绕开 | 取决于实现 | 慢 |

\* 不需要 root，但需要能 attach 进程（debuggable 或 ptrace 权限）。

---

## 2. 按代际的路线

### 2.1 一代（整体 DEX 加密 / stub-loader）

```
第 1 选：frida-dexdump（最快验证）
    frida-dexdump -U -f com.target.app -d
    ↓ 输出里有目标类？
    ├─ 有 → 核验（空方法比 < 5%）→ 完成
    └─ 没有 / 被检测杀 → 第 2 选

第 2 选：dex_scan.js（本包，可控性更好）
    frida -U -f com.target.app -l _scripts/dex_scan.js --no-pause
    四次采样，去重落盘

第 3 选：panda-dex-dumper（有 root）
    更稳，ptrace attach，不易被 Java 层检测

第 4 选：FART（刷机，最全）
    代价大但覆盖最全，难啃的壳用它

第 5 选：内核注入（壳检测 Frida/LSPosed/ptrace 时）
    Akane + JDex2 类方案，绕过一切用户态检测
```

### 2.2 二代（函数抽取 / fdex-overlay）

```
重要：二代不是"dump 一下就有"，而是要【触发方法回填】

路线 A：FART（推荐）
    刷 FART ROM → 跑 App → 它主动调用全方法 → /sdcard/fart/<pkg>/
    优点：覆盖最全；缺点：要刷机

路线 B：Youpk
    专杀抽取壳，AOSP 改版

路线 C：BlackDex（免 root）
    装 APK → 选目标 → 自动脱
    优点：无需 root；缺点：慢，复杂壳可能失败

路线 D：fdex 容器离线解（本包 04 章）
    静态解析容器 → 找密钥 → 离线解段 → 重建方法体（05 章）
    优点：不依赖设备；缺点：要逆向加密方式
```

**关键认知**：二代的「dump」只拿到**已回填的方法**。必须：
1. 打业务点（登录、进主页、点按钮）触发更多方法
2. 反复采样
3. 用空方法比例判断抽干净没有

### 2.3 三代（VMP / Java2C）

```
没有"一键工具"。路线：
1. 先把能 dump 的 DEX 拿到（走一代/二代流程）
2. 剩下 native 桩走 unidbg 重放
3. 判「是不是真 VMP」→ 07 章的四条数据流
4. 是 VMP → 07 章的 opcode 恢复流程
```

### 2.4 四代（白盒 + VMP）

```
1. 反调试必须先过（02 章）
2. so 若被 OLLVM → 06 章还原
3. 判 VMP / 白盒 → 07 / 08 章
4. 白盒用 DCA（首选，08 章有脚本）
```

---

## 3. 按壳家族的经验路线

| 家族 | 首选 | 备选 | 注意 |
|---|---|---|---|
| 360 加固 | FART | frida-dexdump → 内核注入 | 企业版可能 VMP |
| 腾讯乐固 | BlackDex / FART | frida-dexdump | 老版本一代可直接 dump |
| 爱加密 | FART | 内核注入 | 金融版常四代 |
| 梆梆 | FART | 04 章离线解 fdex | `libDexHelper` 二代经典 |
| 百度加固 | frida-dexdump | BlackDex | 相对简单 |
| 阿里聚安全 | frida-dexdump | FART | 注意 `libsgmain` 是通信加密不是壳 |
| 娜迦 | unidbg（三代） | 内核注入 | `libchaosvmp` 是 VMP |
| 网易易盾 | FART | BlackDex | |
| 顶象 / T 盾 | 内核注入 → 07 章 | unidbg | 三代/四代为主 |

> 这只是**先验**。实际按 01 判出的 `variant` 走，不按家族名。

---

## 4. 脱壳失败的系统排查

**不要瞎试，按这个顺序查**：

```
1. 确认壳代际判对了没有？
   └─ 回 01 章，看 variant/generation
      最常见的错：把二代（抽取）当一代（加密）→ 怎么 dump 都是空的

2. dump 出来的是目标 App 的类吗？
   └─ grep -rl "Lcom/target/" smali | head
      只有 Ljava/ Landroid/ → 只拿到 framework，采集失败

3. 空方法比例多少？
   └─ < 5%  → 采集成功
      > 10% → 二代特征，要走 FART/Youpk 或 04 章
      > 40% → 典型抽取壳

4. 进程能 attach 吗？
   └─ 不能 → 02 章反调试没过，先解决

5. dex magic 对不对？file_size 与长度一致吗？
   └─ 不对 → dump 越界或截断，缩小扫描区段重采

6. 采样时机对吗？
   └─ 壳常分阶段释放 dex，单次采样不够
      改成多次（1.5s / 5s / 10s / 18s）

7. 是不是只 dump 到 stub dex？
   └─ 有些壳先加载 stub，再解密真 dex
      延长等待 + 触发业务逻辑
```

---

## 5. 每次脱壳都要记录的信息

```
必记：
  APK SHA-256
  壳家族 / 代际 / variant        ← 01 的输出
  使用的工具 + 版本
  采样次数与时机
  dump 出的 dex 数量与总大小
  空方法比
  是否含目标包类
  最终 jadx 能否反编译核心业务链

不记这些，下次遇到同款壳要重新趟一遍。
```

---

## 6. 代价评估（决定值不值得投入）

| 壳强度 | 预估工时 | 建议 |
|---|---|---|
| 无壳 / 只混淆 | 分钟级 | 直接 jadx |
| 一代免费版壳 | 半小时 | frida-dexdump 一把 |
| 二代抽取壳 | 半天~1 天 | FART 刷机 |
| 三代 VMP | 2~5 天 | 先评估目标价值 |
| 四代白盒 | 1 周+ | 只在明确需要密钥时投入 |

> 现实建议：**先花 10 分钟确认代际**，再决定投入。很多"看起来是四代"的其实是二代。

---

## 7. 完成判据

- [ ] 按 01 的 `variant` 选了工具，不是按家族名
- [ ] 记录了工具版本与采样时机
- [ ] dump 结果核验过（含目标类 + 空方法比）
- [ ] 失败时按第 4 节顺序排查过，能说清卡在第几步
- [ ] 没有把"dump 出文件"当成"脱壳成功"
