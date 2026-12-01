---
name: android-frida-tactics
description: 中文触发：Frida 脚本、hook 模板、加密抓密钥、SSL pinning、抓包、OkHttp hook、SharedPreferences、SQLite、ClassLoader、脱壳 hook、Cipher、SecretKeySpec ｜ Frida 实战战术库：40+ 可直接改目标名使用脚本模板，覆盖通用 hook、加密/签名捕获、网络请求、绕过类、数据存储、脱壳、Native hook。是 02（反调试）与 03~05（脱壳）的执行层弹药库。
version: 1.2.0
author: BeiCai
license: MIT
revision_date: 2026-11-12
category: android-reverse
triggers: [Frida, hook模板, 抓密钥, SSL pinning, 抓包, OkHttp, SharedPreferences, SQLite, ClassLoader, Cipher, SecretKeySpec, frida-trace]
---
# Frida 实战战术库

> 这里放的是**能直接改个类名就跑**的脚本。02 讲怎么过反调试，03~05 讲怎么脱壳，本章是它们的弹药。
> 所有脚本的目标类名/包名都用 `com.target.*` 占位，替换即用。

## 何时使用

- 需要快速拿到加密前的明文 / 密钥 / IV
- 需要抓 HTTPS 但被 SSL Pinning 挡住
- 需要看某个方法被调用时的真实参数与返回值
- 需要 hook ClassLoader / DexFile 做脱壳
- 需要用 frida-trace 快速摸清调用链

---

## 1. 环境与运行方式

```bash
# 设备端（root）
adb push frida-server /data/local/tmp/ && adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "su -c '/data/local/tmp/frida-server &'"

# 三种运行方式
frida -U -f com.target.app -l script.js --no-pause   # spawn（推荐，最早注入）
frida -U com.target.app -l script.js                # attach（进程已跑起来）
frida -U -f com.target.app -l script.js -o log.txt  # 输出到文件

# 快速摸调用链（不用写脚本）
frida-trace -U -f com.target.app -j '*Cipher*!*'
frida-trace -U -f com.target.app -j '*!*encrypt*'
```

---

## 2. 通用 Hook 模板

### 2.1 无参 / 有参方法

```javascript
Java.perform(function () {
  var C = Java.use("com.target.ClassName");

  // 无参
  C.methodName.implementation = function () {
    console.log("[*] methodName called");
    var ret = this.methodName();
    console.log("[*] return: " + ret);
    return ret;
  };

  // 有参（必须写 overload）
  C.methodName.overload('java.lang.String', 'int').implementation = function (s, n) {
    console.log("[*] args: " + s + ", " + n);
    var ret = this.methodName(s, n);
    console.log("[*] return: " + ret);
    return ret;
  };
});
```

### 2.2 构造函数

```javascript
Java.perform(function () {
  var C = Java.use("com.target.ClassName");
  C.$init.overload('java.lang.String').implementation = function (arg) {
    console.log("[*] new ClassName(" + arg + ")");
    this.$init(arg);
  };
});
```

### 2.3 枚举类里所有方法（不知道方法名时先跑这个）

```javascript
Java.perform(function () {
  var C = Java.use("com.target.ClassName");
  C.class.getDeclaredMethods().forEach(function (m) {
    console.log(m.toString());
  });
});
```

### 2.4 枚举所有已加载类（找目标类）

```javascript
Java.perform(function () {
  Java.enumerateLoadedClasses({
    onMatch: function (name) {
      if (name.indexOf("com.target") >= 0) console.log(name);
    },
    onComplete: function () {}
  });
});
```

---

## 3. 加密 / 签名捕获（最高频需求）

### 3.1 Hook AES / Cipher 抓明文与密文

```javascript
Java.perform(function () {
  var Cipher = Java.use("javax.crypto.Cipher");

  Cipher.doFinal.overload('[B').implementation = function (input) {
    var mode = "?";
    try { mode = this.getOpmode(); } catch (e) {}
    console.log("[Cipher.doFinal] mode=" + mode);
    console.log("  IN : " + bytesToHex(input));
    var out = this.doFinal(input);
    console.log("  OUT: " + bytesToHex(out));
    return out;
  };

  // 抓密钥（这一步最关键）
  var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");
  SecretKeySpec.$init.overload('[B', 'java.lang.String').implementation = function (key, algo) {
    console.log("[SecretKeySpec] algo=" + algo + " key=" + bytesToHex(key));
    this.$init(key, algo);
  };

  // 抓 IV
  var IvParameterSpec = Java.use("javax.crypto.spec.IvParameterSpec");
  IvParameterSpec.$init.overload('[B').implementation = function (iv) {
    console.log("[IvParameterSpec] iv=" + bytesToHex(iv));
    this.$init(iv);
  };
});

function bytesToHex(arr) {
  var s = [];
  for (var i = 0; i < arr.length; i++) {
    var h = (arr[i] & 0xff).toString(16);
    s.push(h.length === 1 ? "0" + h : h);
  }
  return s.join("");
}
```

### 3.2 Hook MessageDigest（MD5/SHA）

```javascript
Java.perform(function () {
  var MD = Java.use("java.security.MessageDigest");
  MD.digest.overload('[B').implementation = function (input) {
    var algo = this.getAlgorithm();
    console.log("[MessageDigest " + algo + "] IN : " + bytesToHex(input));
    var out = this.digest(input);
    console.log("[MessageDigest " + algo + "] OUT: " + bytesToHex(out));
    return out;
  };
});
```

### 3.3 Hook HMAC

```javascript
Java.perform(function () {
  var Mac = Java.use("javax.crypto.Mac");
  Mac.doFinal.overload('[B').implementation = function (input) {
    console.log("[Mac " + this.getAlgorithm() + "] IN : " + bytesToHex(input));
    var out = this.doFinal(input);
    console.log("[Mac] OUT: " + bytesToHex(out));
    return out;
  };
});
```

### 3.4 主动调用解密函数（拿到密文后自己解）

```javascript
Java.perform(function () {
  var C = Java.use("com.target.Crypto");
  // 直接调它的解密方法，绕开流程
  var plain = C.decrypt("BASE64_OR_HEX_CIPHERTEXT");
  console.log("[decrypt] " + plain);
});
```

---

## 4. 网络请求 Hook

### 4.1 OkHttp3 请求/响应

```javascript
Java.perform(function () {
  try {
    var Builder = Java.use("okhttp3.Request$Builder");
    var Request = Java.use("okhttp3.Request");

    // 抓所有请求（含 header 与 body）
    var RealCall = Java.use("okhttp3.RealCall");
    RealCall.execute.implementation = function () {
      var req = this.request();
      console.log("[OkHttp] " + req.method() + " " + req.url().toString());
      try {
        var body = req.body();
        if (body) console.log("  body: " + body.toString());
      } catch (e) {}
      var resp = this.execute();
      console.log("  -> " + resp.code());
      return resp;
    };
  } catch (e) { console.log("[-] OkHttp hook 失败: " + e); }
});
```

### 4.2 URL / HttpURLConnection

```javascript
Java.perform(function () {
  var URL = Java.use("java.net.URL");
  URL.openConnection.implementation = function () {
    console.log("[URL] " + this.toString());
    return this.openConnection();
  };
});
```

### 4.3 WebView 加载的 URL

```javascript
Java.perform(function () {
  var WV = Java.use("android.webkit.WebView");
  WV.loadUrl.overload('java.lang.String').implementation = function (u) {
    console.log("[WebView] " + u);
    return this.loadUrl(u);
  };
});
```

### 4.4 SSL Pinning 三套绕过（按框架选）

```javascript
Java.perform(function () {
  // (a) TrustManager 全放行
  try {
    var X509TM = Java.use("javax.net.ssl.X509TrustManager");
    var TM = Java.registerClass({
      name: "com.custom.TM",
      implements: [X509TM],
      methods: {
        checkClientTrusted: function (chain, authType) {},
        checkServerTrusted: function (chain, authType) {},
        getAcceptedIssuers: function () { return []; }
      }
    });
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    var ctx = SSLContext.getInstance("TLS");
    ctx.init(null, [TM.$new()], null);
    SSLContext.init.implementation = function (km, tm, sr) {
      this.init(km, [TM.$new()], sr);
    };
    console.log("[+] TrustManager 已放行");
  } catch (e) {}

  // (b) OkHttp CertificatePinner
  try {
    var CP = Java.use("okhttp3.CertificatePinner");
    CP.check.overload('java.lang.String', 'java.util.List').implementation = function () {};
    console.log("[+] OkHttp CertificatePinner 已空实现");
  } catch (e) {}

  // (c) TrustKit / 自定义
  try {
    var TrustKit = Java.use("com.datatheorem.android.trustkit.pinning.OkHostnameVerifier");
    TrustKit.verify.overload('java.lang.String', 'javax.net.ssl.SSLSession').implementation = function () { return true; };
    console.log("[+] TrustKit 已放行");
  } catch (e) {}
});
```

> 更省事：`objection -g com.target.app explore` → `android sslpinning disable`

---

## 5. 数据存储 Hook

### 5.1 SharedPreferences 读写

```javascript
Java.perform(function () {
  var SPImpl = Java.use("android.app.SharedPreferencesImpl");
  SPImpl.getString.implementation = function (k, d) {
    var v = this.getString(k, d);
    console.log("[SP.get] " + k + " = " + v);
    return v;
  };
  SPImpl.edit.implementation = function () {
    console.log("[SP.edit] called");
    return this.edit();
  };
});
```

### 5.2 SQLite 查询语句

```javascript
Java.perform(function () {
  var DB = Java.use("android.database.sqlite.SQLiteDatabase");
  DB.rawQuery.overload('java.lang.String', '[Ljava.lang.String;').implementation = function (sql, args) {
    console.log("[SQL] " + sql + "  args=" + args);
    return this.rawQuery(sql, args);
  };
});
```

### 5.3 文件读写（抓 key 文件、配置）

```javascript
Java.perform(function () {
  var FIS = Java.use("java.io.FileInputStream");
  FIS.$init.overload('java.io.File').implementation = function (f) {
    console.log("[FIS] " + f.getAbsolutePath());
    return this.$init(f);
  };
});
```

---

## 6. 脱壳相关（配合 03 / 04 / 05）

### 6.1 ClassLoader 枚举 + DexFile

```javascript
Java.perform(function () {
  Java.enumerateClassLoaders({
    onMatch: function (loader) {
      try {
        var list = loader.getDexFileList();
        console.log("[loader] " + loader + "  dex=" + list);
      } catch (e) {
        // 部分 ROM 无 getDexFileList，走内存扫描
      }
    },
    onComplete: function () {}
  });
});
```

### 6.2 Hook loadClass 看壳何时补方法体

```javascript
Java.perform(function () {
  var BDC = Java.use("dalvik.system.BaseDexClassLoader");
  BDC.findClass.implementation = function (name) {
    var c = this.findClass(name);
    if (name && name.indexOf("com.target") >= 0) console.log("[class] " + name);
    return c;
  };
});
```

### 6.3 内存扫 DEX magic 并落盘

见 `_scripts/dex_scan.js`（四次采样，去重）。

---

## 7. Native Hook

### 7.1 Hook libc（文件/网络/内存）

```javascript
// open（看它访问了哪些敏感路径）
Interceptor.attach(Module.findExportByName(null, "open"), {
  onEnter: function (args) { this.p = args[0].readCString(); },
  onLeave: function (ret) {
    if (this.p && /su|magisk|xposed|frida/i.test(this.p)) {
      console.log("[open] BLOCKED " + this.p);
      ret.replace(-1);
    }
  }
});

// 任意 so 里的函数（用偏移）
var base = Module.findBaseAddress("libtarget.so");
Interceptor.attach(base.add(0x1234), {
  onEnter: function (args) {
    console.log("arg0: " + args[0].readCString());
  },
  onLeave: function (ret) {
    console.log("ret: " + ret);
  }
});
```

### 7.2 内存搜索与 patch

```javascript
// 搜索模块内字符串
var m = Process.findModuleByName("libtarget.so");
Memory.scan(m.base, m.size, "48 65 6C 6C 6F", {
  onMatch: function (addr, size) { console.log("found @ " + addr); },
  onComplete: function () {}
});

// patch 成 NOP（ARM64）
var addr = Module.findBaseAddress("libtarget.so").add(0x5678);
Memory.patchCode(addr, 4, function (code) {
  var w = new Arm64Writer(code, { pc: addr });
  w.putNop();
  w.flush();
});
```

### 7.3 抓 so 里的解密函数输出

```javascript
var base = Module.findBaseAddress("libtarget.so");
Interceptor.attach(base.add(0x1a2b4), {     // 解密函数偏移
  onLeave: function (ret) {
    try { console.log("[str] " + ret.readCString()); } catch (e) {}
  }
});
```

---

## 8. 常用工具函数

```javascript
function bytesToHex(arr) {
  var s = [];
  for (var i = 0; i < arr.length; i++) {
    var h = (arr[i] & 0xff).toString(16);
    s.push(h.length === 1 ? "0" + h : h);
  }
  return s.join("");
}

function hexToBytes(hex) {
  hex = hex.replace(/^0x/, "");
  var out = [];
  for (var i = 0; i < hex.length; i += 2) out.push(parseInt(hex.substr(i, 2), 16));
  return out;
}

function printStack(tag) {
  console.log("--- " + tag + " stack ---");
  console.log(Java.use("android.util.Log").getStackTraceString(Java.use("java.lang.Throwable").$new()));
}
```

---

## 9. 实战节奏

```
1. 先跑「枚举所有已加载类」+「枚举某类所有方法」→ 摸清结构
2. 用 frida-trace 快速看哪些方法被调（-j '*encrypt*'）
3. 定位到加密点后，上 Cipher/SecretKeySpec/IvParameterSpec 三连 → 拿明文+密钥
4. 网络层：OkHttp/URL hook → 看请求体是否已加密（对比加密点的输出）
5. 卡住时：printStack() 从调用栈反查上层逻辑
```

---

## 10. 完成判据

- [ ] 目标类名/方法名已确认（不是猜的）
- [ ] 脚本里没有残留 `com.target.*` 占位符
- [ ] 拿到的东西有落盘（明文/密钥/请求体），不是只打日志
- [ ] 若 hook 失败，写明原因（类不存在 / 方法签名不对 / 被反调试杀了）
- [ ] 被反调试挡住时已转 `android-anti-debug`，不是硬试
