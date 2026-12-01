# Android 逆向工具链自检（Windows PowerShell 版）
# 用法: powershell -ExecutionPolicy Bypass -File check_env.ps1
# 说明: 只报告，不自动安装。缺什么按 17-toolchain 的清单补。

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

function Chk($name, $cmd, $verArg) {
    $g = Get-Command $cmd -ErrorAction SilentlyContinue
    if ($g) {
        $v = ""
        try { $v = (& $cmd $verArg 2>&1 | Select-Object -First 1) } catch {}
        "{0,-14} OK    {1}" -f $name, $v
    } else {
        "{0,-14} MISS" -f $name
    }
}

Write-Host "=== 基础工具 ===" -ForegroundColor Cyan
Chk "java"       "java"       "-version"
Chk "python"     "python"     "--version"
Chk "jadx"       "jadx"       "--version"
Chk "apktool"    "apktool"    "--version"
Chk "baksmali"   "baksmali"   "--version"
Chk "adb"        "adb"        "version"
Chk "zipalign"   "zipalign"   "-h"
Chk "apksigner"  "apksigner"  "--version"

Write-Host "`n=== 动态 ===" -ForegroundColor Cyan
Chk "frida"      "frida"      "--version"
Chk "frida-ps"   "frida-ps"   "--version"
Chk "objection"  "objection"  "version"

Write-Host "`n=== 静态 ===" -ForegroundColor Cyan
Chk "r2"         "r2"         "-v"
Chk "rizin"      "rizin"      "-v"
foreach ($p in @("$env:ProgramFiles\IDA*", "$env:LOCALAPPDATA\Programs\IDA*")) {
    $f = Get-ChildItem $p -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($f) { "ida            OK    $($f.Name)" }
}

Write-Host "`n=== Python 包 ===" -ForegroundColor Cyan
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if ($py) {
@'
mods = {"frida":"frida","unicorn":"unicorn","angr":"angr","capstone":"capstone",
        "keystone":"keystone","pefile":"pefile","pycryptodome":"Crypto",
        "gmssl":"gmssl","lief":"lief","androguard":"androguard"}
for label, mod in mods.items():
    try:
        __import__(mod); print(f"{label:16} OK")
    except ImportError:
        print(f"{label:16} MISS")
'@ | Out-File -Encoding utf8 "$env:TEMP\_pk.py"
    & $py "$env:TEMP\_pk.py"
    Remove-Item "$env:TEMP\_pk.py" -Force -ErrorAction SilentlyContinue
}

Write-Host "`n=== 设备 ===" -ForegroundColor Cyan
if (Get-Command adb -ErrorAction SilentlyContinue) { adb devices }

Write-Host "`n=== 结论 ===" -ForegroundColor Cyan
Write-Host "MISS 项不影响已有流程时可以先干；关键项（java/python/adb/frida）缺了先补。"
