---
name: android-apk-structure
description: 中文触发：APK 结构、DEX 格式、文件头、class_defs、method_ids、code_off、字符串池、smali 结构、arsc 资源、SO 节表、ELF 头、JNI 静态注册、动态注册、RegisterNatives ｜ Android 二进制结构详解：DEX 头与各表偏移、smali 语法要点、ARSC 资源格式、SO 的 ELF 结构与 JNI 注册机制。是 01/03/05/12 判读数据的地基。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [APK结构, DEX格式, 文件头, class_defs, code_off, smali, arsc, ELF头, JNI注册, RegisterNatives]
---
# Android 二进制结构（判读地基）

> 前面几章反复用「DEX 头偏移」「code_off」「空方法比例」「JNI 注册」这些概念。
> 这一章把它们讲透——**结构不清，后面的判定全是猜**。

## 何时使用

- 需要手写脚本解析 DEX（判定抽取、定位方法体）
- 看到 `code_off == 0` 但不确定它的含义
- 需要读 ARSC 资源（改包名、找硬编码配置）
- 分析 SO 的 JNI 注册方式（静态 vs 动态）
- 需要理解 smali 语法才能改代码

---

## 1. DEX 文件结构

### 1.1 头部偏移表（**必须背下来，写脚本全靠它**）

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0x00 | 8 | magic | `dex\n035\0`（或 036/037/038/039） |
| 0x08 | 4 | checksum | adler32，范围 `bytes[12:]` |
| 0x0C | 20 | signature | SHA-1，范围 `bytes[32:]` |
| 0x20 | 4 | **file_size** | 整个文件长度 |
| 0x24 | 4 | header_size | 固定 0x70 |
| 0x28 | 4 | endian_tag | `0x12345678`（小端） |
| 0x2C | 4 | link_size | |
| 0x30 | 4 | link_off | |
| 0x34 | 4 | map_off | map_list 位置 |
| 0x38 | 4 | string_ids_size | 字符串数 |
| 0x3C | 4 | string_ids_off | 字符串表位置 |
| 0x40 | 4 | type_ids_size | 类型数 |
| 0x44 | 4 | type_ids_off | |
| 0x48 | 4 | proto_ids_size | 方法原型数 |
| 0x4C | 4 | proto_ids_off | |
| 0x50 | 4 | field_ids_size | 字段数 |
| 0x54 | 4 | field_ids_off | |
| 0x58 | 4 | method_ids_size | 方法数 |
| 0x5C | 4 | method_ids_off | |
| 0x60 | 4 | class_defs_size | 类定义数 |
| 0x64 | 4 | class_defs_off | |
| **0x68** | 4 | **data_size** | 数据区大小 |
| **0x6C** | 4 | **data_off** | 数据区起始 → `valid_data_end = data_off + data_size` |

> ⚠️ **最容易写错的两个**：`0x68` 是 `data_size`、`0x6C` 是 `data_off`。
> 写成 `0x24` 那对是 `header_size`/`endian_tag`，算出来的 overlay 全错。

### 1.2 解析骨架

```python
import struct

def parse_dex_header(b):
    if len(b) < 0x70 or b[:4] != b"dex\n":
        return None
    return {
        "magic": b[:8],
        "checksum": struct.unpack_from("<I", b, 0x08)[0],
        "file_size": struct.unpack_from("<I", b, 0x20)[0],
        "header_size": struct.unpack_from("<I", b, 0x24)[0],
        "map_off": struct.unpack_from("<I", b, 0x34)[0],
        "string_ids": (struct.unpack_from("<I", b, 0x38)[0], struct.unpack_from("<I", b, 0x3C)[0]),
        "type_ids":   (struct.unpack_from("<I", b, 0x40)[0], struct.unpack_from("<I", b, 0x44)[0]),
        "method_ids": (struct.unpack_from("<I", b, 0x58)[0], struct.unpack_from("<I", b, 0x5C)[0]),
        "class_defs": (struct.unpack_from("<I", b, 0x60)[0], struct.unpack_from("<I", b, 0x64)[0]),
        "data_size": struct.unpack_from("<I", b, 0x68)[0],
        "data_off":  struct.unpack_from("<I", b, 0x6C)[0],
    }
```

### 1.3 class_def_item 与 code_off —— 抽取壳的核心

`class_defs_off` 指向 `class_def_item` 数组，每项 32 字节：

```
class_def_item (32 bytes):
  +0x00 class_idx          (u32)  指向 type_ids
  +0x04 access_flags       (u32)
  +0x08 superclass_idx     (u32)
  +0x0C interfaces_off     (u32)
  +0x10 source_file_idx    (u32)
  +0x14 annotations_off    (u32)
  +0x18 class_data_off     (u32)  ← 0 表示无成员
  +0x1C static_values_off  (u32)
```

`class_data_item`（变长，ULEB128 编码）里有 `method` 列表，每个 `encoded_method`：

```
encoded_method:
  method_idx_diff  (uleb128)
  access_flags     (uleb128)
  code_off         (uleb128)   ← **0 = 方法体被抽走（抽取壳的铁证）**
```

> **这就是 05 章「空方法比例」判据的物理来源**：
> `code_off == 0` 的方法，在 dex 里根本没有方法体字节码，必须从内存回填。

```python
def uleb128(data, off):
    result = shift = 0
    while True:
        b = data[off]; off += 1
        result |= (b & 0x7f) << shift
        if not (b & 0x80): break
        shift += 7
    return result, off

def count_empty_methods(b):
    h = parse_dex_header(b)
    if not h: return None
    cd_size, cd_off = h["class_defs"]
    total = empty = 0
    for i in range(cd_size):
        base = cd_off + i * 32
        class_data_off = struct.unpack_from("<I", b, base + 0x18)[0]
        if class_data_off == 0: continue
        off = class_data_off
        sf, off = uleb128(b, off)      # static_fields_size
        inf, off = uleb128(b, off)     # instance_fields_size
        dm, off = uleb128(b, off)      # direct_methods_size
        vm, off = uleb128(b, off)      # virtual_methods_size
        for _ in range(sf + inf):      # 跳过字段
            _, off = uleb128(b, off); _, off = uleb128(b, off)
        for _ in range(dm + vm):
            _, off = uleb128(b, off)   # method_idx_diff
            _, off = uleb128(b, off)   # access_flags
            code_off, off = uleb128(b, off)
            total += 1
            if code_off == 0: empty += 1
    return {"total": total, "empty": empty, "ratio": empty / max(total, 1)}
```

---

## 2. smali 语法要点（改代码必备）

```smali
.class public Lcom/target/Foo;
.super Ljava/lang/Object;

# 字段
.field private static final TAG:Ljava/lang/String; = "Foo"
.field private mCount:I

# 方法
.method public constructor <init>()V
    .registers 1              # 总寄存器数（含参数）
    .prologue                 # 可省
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static check(Ljava/lang/String;)Z
    .registers 3
    .param p0, "input"        # 可选，只为可读性

    const/4 v0, 0x0           # v0 = 0 (false)
    if-eqz p0, :cond_0        # p0 == null → 跳
    const/4 v0, 0x1           # v0 = 1 (true)

    :cond_0
    return v0
.end method
```

### 2.1 寄存器命名

| 写法 | 含义 |
|---|---|
| `v0`, `v1` | 局部寄存器（按声明顺序） |
| `p0`, `p1` | 参数寄存器（实例方法的 `p0` 是 `this`） |
| `.registers N` | **总数**（局部 + 参数） |
| `.locals N` | **仅局部**（参数另算） |

> 改方法时最常见的崩：`.registers` 数量不够放新增的临时值 → 类型校验失败。
> 加寄存器就同时改 `.registers`。

### 2.2 常见 patch 模式

```smali
# 1) 无条件跳转（跳过校验）
# 原： if-eqz v0, :cond_fail
nop
nop
nop

# 2) 强制返回 true（改 boolean 方法）
.method public isVip()Z
    .registers 2
    const/4 v0, 0x1
    return v0
.end method

# 3) 强制返回 false（跳过 root 检测）
.method public isRooted()Z
    .registers 2
    const/4 v0, 0x0
    return v0
.end method

# 4) 改字符串常量
const-string v0, "original"      # 改成
const-string v0, "patched"

# 5) 打日志（调试用）
const-string v1, "TAG"
invoke-static {v1, v0}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I
```

### 2.3 类型描述符对照

| Java | smali |
|---|---|
| `void` | `V` |
| `boolean` | `Z` |
| `int` | `I` |
| `long` | `J` |
| `String` | `Ljava/lang/String;` |
| `byte[]` | `[B` |
| `Object[]` | `[Ljava/lang/Object;` |
| `int[][]` | `[[I` |

---

## 3. ARSC 资源格式

`resources.arsc` 是二进制资源表。

```bash
# 快速看（不用完全解析）
aapt2 dump resources target.apk | head -50
aapt dump resources target.apk | head -50

# 反编译成可读 XML（apktool）
apktool d target.apk -o out/ --no-src
ls out/res/values/
```

结构要点：

```
resources.arsc
├── ResTable_header
├── 全局字符串池（资源名、值）
├── package 列表
│   └── type 列表（string/color/layout/...）
│       └── entry 列表（每个资源 ID）
```

资源 ID 格式：`0xPPTTEEEE`
- `PP` = package（通常 `0x7f`）
- `TT` = type（`string`=0x01、`layout`=0x00...）
- `EEEE` = entry 序号

**用途**：找硬编码配置、改 App 名、定位被混淆的字符串资源。

---

## 4. SO（ELF）结构与 JNI 注册

### 4.1 ELF 快速判读

```bash
file libtarget.so                    # 架构、是否 stripped
readelf -h libtarget.so              # 头：entry、type（DYN=PIE）
readelf -d libtarget.so              # 动态段：依赖、SONAME
readelf -sW libtarget.so | head -40  # 符号表（stripped 就很少）
readelf -r libtarget.so | head       # 重定位（Hikari 的分发表在这）
objdump -T libtarget.so              # 动态符号
```

### 4.2 JNI 注册的两种方式

**静态注册**（函数名即签名）：

```c
// 符号名 = Java_<包名下划线化>_<类名>_<方法名>
JNIEXPORT jstring JNICALL Java_com_target_Security_getSign(
    JNIEnv *env, jobject thiz, jstring input) { ... }
```

```bash
# 一眼看出
nm -D libtarget.so | grep ' Java_'
strings -a libtarget.so | grep 'Java_com_'
```

**动态注册**（`JNI_OnLoad` + `RegisterNatives`）：

```c
static JNINativeMethod methods[] = {
    {"getSign", "(Ljava/lang/String;)Ljava/lang/String;", (void*)native_getSign},
};

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    vm->GetEnv((void**)&env, JNI_VERSION_1_6);
    jclass clazz = env->FindClass("com/target/Security");
    env->RegisterNatives(clazz, methods, sizeof(methods)/sizeof(methods[0]));
    return JNI_VERSION_1_6;
}
```

```bash
# 动态注册的判据：有 JNI_OnLoad，但没有 Java_* 符号
nm -D libtarget.so | grep JNI_OnLoad
nm -D libtarget.so | grep -c ' Java_'     # 0 或极少 → 动态注册
```

### 4.3 在 IDA 里找动态注册的函数表

```
1. 导入 jni.h 类型库：File → Load File → Parse C Header → jni.h
2. 定位 JNI_OnLoad，把第一个参数标成 JavaVM*
3. 找 RegisterNatives 调用：ARM64 是 JNIEnv vtable 偏移 0x6B8/8 = 215 号方法
   （不同 NDK 版本偏移不同，实战按 vtable 序号找）
4. RegisterNatives(clazz, methods, n) 的第二个参数 → JNINativeMethod 数组
5. 数组每项 3 个指针/长度：
     { const char* name; const char* signature; void* fnPtr; }
   读出全部 (名字, 签名, 地址) → 批量重命名
```

```python
# IDAPython：把 JNINativeMethod 数组读出来
import ida_bytes, idc

def read_jni_methods(ea, count):
    out = []
    for i in range(count):
        p = ea + i * 24          # 64 位：3 个 8 字节
        name_p = ida_bytes.get_qword(p)
        sig_p  = ida_bytes.get_qword(p + 8)
        fn_p   = ida_bytes.get_qword(p + 16)
        name = idc.get_strlit_contents(name_p) or b"?"
        sig  = idc.get_strlit_contents(sig_p) or b"?"
        out.append((name.decode(errors="replace"), sig.decode(errors="replace"), fn_p))
    return out
```

---

## 5. ZIP / APK 容器结构

```bash
unzip -l target.apk          # 列出条目
unzip -v target.apk          # 含压缩率、CRC
```

关键条目：

| 路径 | 内容 |
|---|---|
| `classes.dex` / `classes2.dex`... | 代码（可加密） |
| `AndroidManifest.xml` | 二进制 XML |
| `resources.arsc` | 资源表 |
| `lib/<abi>/*.so` | native 库 |
| `assets/` | 原始资源（壳的 payload 常在这） |
| `META-INF/` | 签名（v1） |

**对齐**：`zipalign` 让未压缩条目按 4 字节（或 16KB）边界对齐，影响 `mmap` 加载效率。

---

## 6. 完成判据

- [ ] DEX 头偏移用得对（尤其 `0x68`/`0x6C`）
- [ ] 能自己算出 `class_defs`、`code_off == 0` 的数量
- [ ] 改 smali 时同步调整了 `.registers`
- [ ] SO 的 JNI 注册方式已判定（静态 / 动态），动态的有函数表
- [ ] 解析脚本的输出能与 `baksmali` / `jadx` 的结果对得上

---

## 11. 字符串批量解密（实测补充）

DEX 里大量字符串被 `解密函数(密文, key)` 包着，jadx 出来全是乱码。
这一节给出**通用处理流程**，适用于任何「同进程、无外部密钥」的字符串加密。

### 11.1 先找到解密函数

```bash
# 特征：两个 String 参数、返回 String、方法体是「解码 + 逐字节运算」
grep -rn --include=*.java -E 'static String \w+\(String \w+, String \w+\)' out/sources | head
```

实测常见形态（方法名常被混淆成单字母）：

```java
public static String f(String enc, String key) {
    byte[] d = e(enc);              // ← 先 base64 解码
    byte[] k = e(key);
    for (int i = 0; i < d.length; i++)
        d[i] = (byte)(d[i] ^ k[i % k.length]);   // ← 再逐字节 XOR
    return new String(d, UTF_8);
}
```

### 11.2 注意：可能是**自定义 base64 表**

实测遇到的坑：`e()` 不是标准 base64，而是自己维护的 `int[256]` 映射表
（`-1`/`-2` 表示 padding）。

```java
// 标准表
"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
// 自定义表在 static 块里初始化，形如 int[] c = new int[256]
```

**判定方法**：

```python
# 先用标准 base64 试，解不出来再找自定义表
import base64
try:
    base64.b64decode("wPBCJzai0h/c4g==")
    # 解出来了且 XOR 后是合法 UTF-8 → 标准表
except Exception:
    # 找 static 块里的 int[]，按索引构建自定义解码表
    pass
```

实测的样本恰好用的是**标准表**（虽然方法名混淆了）。
先试标准表能省大量时间。

### 11.3 批量替换脚本

```python
CALL_RE = re.compile(r'b\.f\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*\)')

def dec(enc, key):
    d = base64.b64decode(enc.replace('\\n','\n').strip())
    k = base64.b64decode(key.replace('\\n','\n').strip())
    return bytes(d[i] ^ k[i % len(k)] for i in range(len(d))).decode('utf-8')

# 扫全库 → 建立 (密文,key) → 明文 映射 → 正则替换回带转义的 Java 字面量
```

完整实现见 `_scripts/decrypt.py`（`--scan` 出对照表，`--patch` 就地替换）。

实测规模：102 个类 / **2588 处字符串 / 2544 个唯一密文对**，全部解出，
解密后源码可直接对读业务逻辑。

### 11.4 完成判据（本节补充）

- [ ] 已找到解密函数（不是逐个手工推）
- [ ] 确认用标准 base64 还是自定义表
- [ ] 全库替换后**抽样验证**至少 3 处（密文 → 明文 语义通顺）
- [ ] 替换用的是**转义后的 Java 字面量**（换行、引号、反斜杠）
- [ ] 保留了原始未解密版本（对照用）
