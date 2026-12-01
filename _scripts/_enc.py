#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
输出编码引导 —— 让所有脚本在任何 Windows 控制台下都不乱码、不崩

问题:
    Windows 默认控制台代码页是 936（GBK）。Python 的 sys.stdout.encoding
    随之变成 gbk，于是：
      - 打印中文 → 若控制台实际按 UTF-8 解码 → 乱码
      - 打印 GBK 无法表示的字符（如 emoji、部分符号）→ UnicodeEncodeError 直接崩

    更麻烦的是「同一台机器上不同终端编码不同」：
      - cmd.exe / 直接双击        → cp936
      - Windows Terminal 默认     → UTF-8
      - VS Code 集成终端          → UTF-8
      - CI / 重定向到文件         → 取决于 locale

    结果就是「在我机器上好好的，换台机器乱码」。

做法:
    所有脚本在 main 之前调一次 setup()：
      1. 把 stdout/stderr 重设为 UTF-8，errors="replace"
         （replace 保证永不崩，最坏是显示成 ? 而不是抛异常中断分析）
      2. Windows 下尝试把控制台代码页切到 65001（UTF-8）
         失败就静默跳过 —— 有些环境（重定向、服务、CI）没有控制台，chcp 会失败
      3. 不改变任何业务逻辑，纯输出层

用法:
    from _enc import setup
    setup()

    或者脚本与 _enc.py 不同目录时：
    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from _enc import setup
    setup()
"""

import sys
import os

_done = False


def setup(force=False):
    """
    幂等。重复调用无副作用。
    返回 True 表示已尽力设置，False 表示无需/无法设置。
    """
    global _done
    if _done and not force:
        return True
    _done = True

    # 1) stdout / stderr → UTF-8，永不抛 UnicodeEncodeError
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None:
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            # Python < 3.7 或被替换成非 TextIOWrapper（如 pytest 捕获）
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError, AttributeError):
            # 流已关闭、或是内存流 —— 都不影响继续跑
            pass

    # 2) Windows 控制台代码页 → 65001
    if os.name == "nt":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            # SetConsoleOutputCP(65001) / SetConsoleCP(65001)
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
        except Exception:
            # 无控制台（重定向/服务/CI）、或无权限 —— 静默跳过
            pass

    # 3) 文件读写默认也用 UTF-8，避免 open() 不带 encoding 时按 cp936 读
    #    注意：只在 Python 3.7+ 且用户未显式设置 PYTHONUTF8 时补，不覆盖用户选择
    if sys.version_info >= (3, 7) and not os.environ.get("PYTHONUTF8"):
        os.environ.setdefault("PYTHONUTF8", "1")

    return True


def safe_print(*args, **kwargs):
    """兜底打印：即便上面的 setup 全失败，也不会因编码问题崩掉。"""
    try:
        print(*args, **kwargs)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, "encoding", None) or "ascii"
        text = " ".join(str(a) for a in args)
        print(text.encode(enc, errors="replace").decode(enc, errors="replace"), **kwargs)


if __name__ == "__main__":
    setup()
    print("stdout.encoding =", sys.stdout.encoding)
    print("stderr.encoding =", sys.stderr.encoding)
    print("中文测试：壳识别 / 密钥恢复 / 方法体重建 ✓")
    print("符号测试：→ ← ↑ ↓ ✅ ❌ ⚠")
