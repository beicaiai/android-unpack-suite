---
name: android-shell-profiles
description: 中文触发：壳档案、360加固细节、乐固、爱加密、梆梆、娜迦、易盾、顶象、各家特征、入口类、so 清单、已知弱点、绕法 ｜ 16 家主流加固的逐家档案：专属文件清单、stub 入口、代际分布、已知弱点与绕过思路、踩坑记录。按厂商查，不再靠通用表猜。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [壳档案, 360加固, 乐固, 爱加密, 梆梆, 娜迦, 易盾, 顶象, 通付盾, 几维, 入口类, 已知弱点]
---
# 加固厂商档案（逐家）

> 01 是「怎么判」，这里是「判出来之后怎么打」。
> **每条都标了置信度**：`[高]` = 专属特征不易误判；`[中]` = 需组合验证。

## 何时使用

- 01 已经判出具体厂商，需要该厂商的细节
- 需要知道某家的 stub 入口类名、so 清单
- 想知道某家哪一代最常出现、弱点在哪
- 踩坑前先看看别人踩过什么

---

## 1. 360 加固（`qihoo-360-jiagu`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | `libjiagu.so` `libjiagu_art.so` `libjiagu_a64.so` `libjiagu_x86.so`、`assets/libjiagu.so`、`assets/libjiagu_data.bin` |
| **stub 入口** `[高]` | `com.stub.StubApp`、`com.qihoo.util.StubApp`、`com.qihoo.util.*` |
| **代际分布** | 免费版多二代；企业版可能三/四代 |
| **已知弱点** | 早期版本 `libjiagu` 的 dex 释放点固定，内存扫 magic 命中率高；对 Frida 的检测较弱 |
| **推荐路线** | 一代 → `frida-dexdump`；二代 → FART；被检测 → 内核注入 |
| **踩坑** | `libjiagu_art.so` 存在不代表二代；要看容器与空方法比 |

---

## 2. 腾讯乐固 / 御安全（`tencent-legu`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | 旧：`libshella.so` `libshellx.so` `libshell-super.2019.so`；新：`libtup.so` `libtosprotection*.so`、`assets/0OO00l111l1l` |
| **stub 入口** `[高]` | `com.tencent.StubShell.TxAppEntry`、`com.tencent.bugly.legu.*` |
| **代际分布** | 老版本一代（整 dex 加密）；主流二代 |
| **已知弱点** | `assets/0OO00l111l1l` 是加密的 dex 容器，可离线分析；一代时 `classes0.dex` 是加密体 |
| **推荐路线** | 一代 → `frida-dexdump`；二代 → BlackDex / FART |
| **踩坑** | `libshellx.so` 名字相似但版本差异大，别按名字套偏移 |

---

## 3. 爱加密（`ijiami`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | `libexec.so` `libexecmain.so` `libiawm*.so`、`ijiami.dat`、`assets/ijiami.ajm`、`assets/ijiami.dat` |
| **stub 入口** `[高]` | `com.shell.SuperApplication`、`s.h.e.l.l.S`、`com.shell.NativeStub` |
| **代际分布** | 二~四代；金融类常见四代（VMP + 白盒） |
| **已知弱点** | `libexec.so` 负责 dex 释放，hook 它比扫内存更准；`s.h.e.l.l.S` 类名的字符串容易搜到 |
| **推荐路线** | 二代 → FART；三代 → unidbg；四代 → 先过 02/06 再 08 |
| **踩坑** | 反调试较密（TracerPid + maps + 时序三连），`02` 章要全开 |

---

## 4. 梆梆（`bangcle-secneo`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | `libsecexe.so` `libsecmain.so` `libsecshell.so` `libDexHelper.so` `libSecShell*.so` |
| **stub 入口** `[高]` | `com.secneo.apkwrapper.AW`、`com.secneo.apkwrapper.ApplicationWrapper` |
| **代际分布** | `libDexHelper` 是二代经典；高版本上 VMP（三代/四代） |
| **已知弱点** | 二代时 fdex 容器结构相对规整，`04` 章离线解可行；`libDexHelper.so` 里的解密函数好用 unidbg 重放 |
| **推荐路线** | 二代 → **`04` 章离线解 fdex**（不必刷机）；失败再 FART |
| **踩坑** | **梆梆既是一代也是二代**，别看到 `libDexHelper` 就直接 FART |

---

## 5. 百度加固（`baidu-protect`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | `libbaiduprotect.so` `libbaiduprotect_x86.so` `libbaiduprotect_a64.so` |
| **stub 入口** `[高]` | `com.baidu.protect.StubApplication` |
| **代际分布** | 主要为二代，相对简单 |
| **已知弱点** | 反调试弱；dex 释放点好定位 |
| **推荐路线** | `frida-dexdump` 通常一把过 |
| **踩坑** | 少 |

---

## 6. 阿里聚安全（`ali-mobisec`）

| 项 | 内容 |
|---|---|
| **专属文件** `[中]` | `libmobisec.so` `libfakejni.so`、`aliprotect.dat` |
| **极易误判** `[高]` | `libsgmain.so` `libsgmainso-*.so` —— 这是**通信加密 SDK**，大量**没加壳**的阿里系 App 都有 |
| **stub 入口** `[高]` | `com.ali.mobisecenhance.StubApplication` |
| **代际分布** | 二代为主 |
| **推荐路线** | 见 `libmobisec` 才按壳处理；只有 `libsgmain` 时先跑 `01` 的容器判定 |
| **踩坑** | **最容易误判的一家**：把 `libsgmain` 当壳，白忙一场 |

---

## 7. 娜迦（`naga`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | `libchaosvmp.so` `libddog.so` `libfdog.so` `libnagaina.so` `libnagai*.so` |
| **stub 入口** `[高]` | `com.nagain.b` |
| **代际分布** | 三~四代，**VMP 出名** |
| **已知弱点** | `libchaosvmp` 就是 VM 解释器；先按 `07` 章判四条数据流 |
| **推荐路线** | 先拿能 dump 的 dex，再 `07` 章处理 native |
| **踩坑** | 不要期望"一键脱"；这是真 VMP 场景 |

---

## 8. 网易易盾（`netease-yidun`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | `libopenDexHelper.so` `libnesec.so` `libnetsec*.so` |
| **stub 入口** `[高]` | `com.netease.nis.wrapper.MyApplication` |
| **代际分布** | 二~三代 |
| **推荐路线** | FART / BlackDex；三代转 unidbg |
| **踩坑** | `libnesec` 也做通信安全，需与壳区分 |

---

## 9. 顶象 / T 盾（`dingxiang`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | `libtianshu.so` `libtdx*.so` `libdingxiang*.so` |
| **stub 入口** `[中]` | `com.dingxiang.*`、`com.taobao.wireless.security.*`（后者可能是阿里系，需区分） |
| **代际分布** | 三~四代 |
| **推荐路线** | 内核注入 → `07` 章 |
| **踩坑** | 反调试强，`02` 章全开；`libtianshu` 常带完整性自校验 |

---

## 10. 通付盾（`tongfudun`）

| 项 | 内容 |
|---|---|
| **专属文件** `[中]` | `libegis*.so` `libegisbox*.so` |
| **代际分布** | 二~三代，金融/政企常见 |
| **推荐路线** | FART → 三代转 unidbg |

---

## 11. 几维安全 Kiwi（`kiwi`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | `libkwscmm.so` `libkwscr.so` `libkwslinker.so` |
| **代际分布** | 二~三代 |
| **特点** | `libkwslinker` 做 linker 层加固，走 `linker-fake-load-unwrapper` 思路 |
| **推荐路线** | 先看 so 是否被 linker 包装，再常规脱壳 |

---

## 12. 盛大 / 桔梆（`shengda-jb`）

| 项 | 内容 |
|---|---|
| **专属文件** `[中]` | `libsgio.so` `libjb*.so` |
| **代际分布** | 二~三代 |
| **备注** | 较老，样本少，遇到按 custom_shell 处理也行 |

---

## 13. Virbox / 深盾（`virbox`）

| 项 | 内容 |
|---|---|
| **专属文件** `[高]` | `libvbox*.so` `libvprotect*.so` |
| **代际分布** | 三~四代 |
| **特点** | 有 VM 保护（自家 VM，不是 VMP），也有白盒 |
| **推荐路线** | `07` 自定义 VM 分析法 + `08` 白盒 |

---

## 14. 腾讯 VMP / 自研（`tencent-vmp`）

| 项 | 内容 |
|---|---|
| **特征** `[中]` | 单个 `lib*.so` > 3MB + 大量 native 桩，无已知专属文件名 |
| **代际分布** | 三代 |
| **推荐路线** | `07` 章；先证四条数据流 |
| **踩坑** | "so 很大 + 方法全 native" 也可能只是 Java2C，不一定是 VMP |

---

## 15. 自定义 / 无签名壳（`custom_shell`）

| 项 | 内容 |
|---|---|
| **判据** | 小型 stub dex + 高熵 payload + 运行时加载器关系 + 无已知家族命中 |
| **推荐路线** | `01` 定 variant → 一代走 `03`，二代走 `04` |
| **踩坑** | 别硬套某个厂商的方案 |

---

## 16. 通用规律（跨厂商）

1. **同一家的不同版本差异巨大** —— 版本比家族更重要，尽量拿 App 版本号
2. **免费版壳弱、企业版强** —— 同一个 360，免费版二代、企业版可能四代
3. **金融/政企 App 加固更重** —— 因为合规要求
4. **`libsgmain` / `libnesec` 类不是壳** —— 通信加密 SDK 到处都是
5. **先判代际再选工具** —— 家族名只决定"往哪查"，不决定"怎么脱"

---

## 17. 完成判据

- [ ] 命中的厂商在本档案里有对应条目
- [ ] 用的是「专属文件」而不是「通用名」来确认家族
- [ ] 已确认代际（不是从家族推的）
- [ ] 查过该家的「踩坑」条目
- [ ] 若是阿里系，已排除 `libsgmain` 误判
