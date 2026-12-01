---
name: packed-pe-unpack
description: 中文触发：UPX 脱壳、PE 加壳、壳检测、改造 UPX 头修复、高熵段、导入表极少、DIE、pefile ｜ PE/ELF 被 UPX 或改造头壳保护时的识别与脱壳：熵与导入表判据、标准 UPX 解包、被改 magic/节名的手工头修复、脱壳后校验。补充 Android 之外的通用加壳场景。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: reverse
triggers: [UPX, PE加壳, 改头修复, OEP, IAT, DIE]
---
# PE / ELF 加壳脱壳（UPX 与改造头）

> 与 Android 那套（`01`~`05`）并列的**桌面端**加壳场景。
> 核心区别：这里不涉及 DEX 抽取，而是「解压 + 修 IAT + 恢复原始入口」。

## 何时使用

- 静态分析看到高熵节 + 导入表只有 `LoadLibrary`/`GetProcAddress`
- DIE / PEiD / PEStudio 报 UPX 或其他已知壳
- `upx -d` 报 `not packed by UPX`（作者改了 magic 或节名）
- 需要脱壳后再进 IDA 做正经静态分析

---

## 1. 加壳判据（三条交叉，别只看一条）

```bash
# 1.1 DIE 识别
diec suspect.exe

# 1.2 UPX 自检（只测不解）
upx -t suspect.exe

# 1.3 Python：节熵 + 大小 + 导入表
python3 - <<'PY'
import pefile, math
pe = pefile.PE("suspect.exe")
print("Section           raw_size   virt_size  entropy")
for s in pe.sections:
    name = s.Name.decode(errors='replace').rstrip('\x00')
    print(f"{name:16} {s.SizeOfRawData:>9} {s.Misc_VirtualSize:>10}  {s.get_entropy():.2f}")
imps = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
print("\n导入 DLL 数:", len(imps), " 导入函数总数:", sum(len(i.imports) for i in imps))
PY
```

判据：

| 观察 | 含义 |
|---|---|
| 某节熵 > 7.2 且 raw_size 远大于 virt_size | 压缩/加密节 |
| 导入表只有 `LoadLibraryA` + `GetProcAddress` | 运行时解析，典型加壳 |
| 节名 `UPX0` `UPX1` `UPX!` | UPX（未改造） |
| 节名为空或乱码 + 仍有 `UPX!` 残留 | UPX 被改造 |
| 找不到 `UPX!` 但熵与导入表都符合 | 其他壳或更大改造 |

---

## 2. 标准 UPX 解包

```bash
upx -d suspect.exe -o suspect_unpacked.exe
upx -dv suspect.exe            # 详细输出，出错时看这里

# 校验
python3 -c "
import pefile
pe = pefile.PE('suspect_unpacked.exe')
print('节:', [s.Name.decode().rstrip(chr(0)) for s in pe.sections])
print('导入:', len(getattr(pe,'DIRECTORY_ENTRY_IMPORT',[])))
print('入口 RVA: 0x%x' % pe.OPTIONAL_HEADER.AddressOfEntryPoint)
"
```

成功标志：节名恢复正常（`.text` `.rdata` `.data`）、导入表变多、文件变大。

---

## 3. 被改造的 UPX 头修复（关键技巧）

作者常改两处：**`UPX!` magic** 和**节名**。修回去 `upx -d` 就能解。

### 3.1 找 `UPX!` 的位置

UPX 头通常在压缩数据末尾（`p_filesize` 等字段附近）。原始 magic 是 `UPX!` = `55 50 58 21`。

```python
import pefile
pe = pefile.PE("suspect.exe")
data = open("suspect.exe","rb").read()
# 找近似 magic（常见变形：改了 1-2 个字节，或大小写）
for pat in (b"UPX!", b"upx!", b"UPX0", b"UPX1", b"UPX2", b"UPX3"):
    i = 0
    while True:
        i = data.find(pat, i)
        if i < 0: break
        print(f"{pat} @ file offset 0x{i:x}  RVA 0x{pe.get_rva_from_offset(i):x}")
        i += 1
```

若一个都找不到，说明 magic 被整体改掉：用熵跳变定位压缩数据末尾，再按 UPX 头的字段布局
（`version / format / method / level / u_len / c_len / u_file_size ...`）反推位置。

### 3.2 恢复节名与 magic

```python
import pefile, shutil

shutil.copy("suspect.exe", "fixed.exe")
data = bytearray(open("fixed.exe","rb").read())

# (a) 恢复节名：把可疑节改为 UPX0 / UPX1（按原 UPX 布局：第一个是可写空节，第二个是压缩数据）
pe = pefile.PE(data=bytes(data))
upx_like = [s for s in pe.sections if s.get_entropy() > 7.0]
for idx, s in enumerate(upx_like[:2]):
    off = s.get_file_offset()
    name = (b"UPX%d\x00" % idx).ljust(8, b"\x00")
    data[off:off+8] = name
    print(f"节 {idx} 名 -> UPX{idx}")

# (b) 恢复 magic：把已知位置的变形改回 55 50 58 21
for cand in (b"UPX?", b"upx!", b"UPX$"):
    i = bytes(data).find(cand)
    if i >= 0:
        data[i:i+4] = b"UPX!"
        print(f"magic @ 0x{i:x} 已恢复为 UPX!")

open("fixed.exe","wb").write(bytes(data))
```

```bash
upx -d fixed.exe -o final.exe
```

### 3.3 UPX 头字段参考

| 字段 | 偏移（相对 `UPX!` 头起始） | 说明 |
|---|---|---|
| magic | +0 | `UPX!` |
| version | +4 | 版本 |
| format | +5 | 格式码 |
| method | +6 | 压缩方法 |
| level | +7 | 压缩级别 |
| u_len | +8 | 解压后长度 |
| c_len | +12 | 压缩后长度 |
| u_file_size | +16 | 原文件大小 |
| filter | +20 | 过滤器 |
| filter_cto | +21 | 过滤参数 |
| nlz | +24 | 头部大小 |

> 字段布局随 UPX 版本略有差异。以 `u_file_size` 与真实文件大小做校验：
> 解出来的大小应当等于原 PE 的合法大小（能过 `pefile` 解析）。

---

## 4. 非 UPX 的壳

| 壳 | 识别 | 路线 |
|---|---|---|
| ASPack | 节名 `.aspack` `.adata` | 专用 unpacker 或找 OEP |
| Themida / VMProtect | 节名随机、熵极高、代码虚拟化 | 走 `07` 的 VMP 路线；静态基本无效 |
| Enigma | 节名 `.enigma1/.enigma2` | ScyllaHide + 找 OEP |
| 自研壳 | 无已知签名，但有高熵节 + 少导入 | 动态找 OEP + dump + 修 IAT |

### 通用脱壳四步（任何未知壳）

```
1. 找 OEP
   ├─ 栈指针法：入口处 F8 单步过 pushad，在 [ESP] 下硬件断点，命中点附近找大跳转
   ├─ API 断点：GetCommandLineA / VirtualProtect 返回处回溯
   └─ 内存断点：对代码节下写断点，解密完成那刻停下
2. 到 OEP 后 dump 进程内存
3. 修 IAT：Scylla → IAT Autosearch → Get Imports → Fix Dump
4. 校验：能正常解析、能跑、节名与导入表合理
```

---

## 5. 完成判据

- [ ] 壳类型有证据（DIE 输出 / 节熵 / 导入表 / 节名）
- [ ] 脱壳后 `pefile` 能正常解析，节名与导入表合理
- [ ] 入口 RVA 落在 `.text` 内（不是数据节）
- [ ] 文件大小与 `u_file_size` 或原始大小一致（若修过 UPX 头）
- [ ] 原始样本与中间产物都保留（`fixed.exe` 不等于 `final.exe`）
- [ ] 若脱壳失败，写明卡在哪一步（OEP / IAT / 反调试），不要含糊
