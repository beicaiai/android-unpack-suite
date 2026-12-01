// 反反调试 / 反 Hook / 反模拟器 综合绕过
// 用法: frida -U -f com.target.app -l anti_anti.js --no-pause
// 原则: 先全开跑一遍定位在哪一层死；再按实际检测点关掉多余 hook（fopen 全局 hook 会破文件读取）

var CFG = {
  native_ptrace: true,
  native_kill:   true,
  tracerpid:     true,
  java_debug:    true,
  java_props:    true,
  java_file:     true,
  java_runtime:  true,
  fopen_global:  false   // 谨慎：开启会破所有文件读取
};

function hookRet(mod, name, ret, sig) {
  try {
    var p = Module.findExportByName(mod, name);
    if (!p) { console.log('[-] not found: ' + name); return; }
    Interceptor.replace(p, new NativeCallback(function () { return ret; }, sig[0], sig[1]));
    console.log('[+] ' + name + ' -> ' + ret);
  } catch (e) { console.log('[-] ' + name + ' ' + e); }
}

Java.perform(function () {
  // ---------- native ----------
  if (CFG.native_ptrace) hookRet(null, 'ptrace', 0, ['long', ['int', 'int', 'pointer', 'pointer']]);
  if (CFG.native_kill)   hookRet(null, 'kill',   0, ['int',  ['int', 'int']]);
  if (CFG.fopen_global)  hookRet(null, 'fopen',  0, ['pointer', ['pointer', 'pointer']]);

  // TracerPid 清零：拦住 read，发现缓冲里有 TracerPid 就改写
  if (CFG.tracerpid) {
    var read = Module.findExportByName(null, 'read');
    if (read) {
      Interceptor.attach(read, {
        onLeave: function (r) {
          try {
            if (r.toInt32() <= 0) return;
            var buf = this.args[1];
            var s = buf.readCString(1024);
            if (s && s.indexOf('TracerPid') >= 0) {
              var i = s.indexOf('TracerPid');
              buf.add(i).writeUtf8String('TracerPid:\t0\n');
              console.log('[+] TracerPid patched');
            }
          } catch (e) {}
        }
      });
    }
  }

  // ---------- Java ----------
  if (CFG.java_debug) {
    try {
      var Debug = Java.use('android.os.Debug');
      Debug.isDebuggerConnected.implementation = function () { return false; };
      Debug.waitingForDebugger.implementation = function () { return false; };
      console.log('[+] Debug.* -> false');
    } catch (e) {}
  }

  if (CFG.java_props) {
    try {
      var SP = Java.use('android.os.SystemProperties');
      var bad = /qemu|goldfish|frida|magisk|xposed|debuggable|ro\.build\.tags|ro\.secure/i;
      SP.get.overload('java.lang.String').implementation = function (k) {
        if (bad.test(k)) return '';
        return this.get(k);
      };
      SP.get.overload('java.lang.String', 'java.lang.String').implementation = function (k, d) {
        if (bad.test(k)) return '';
        return this.get(k, d);
      };
      console.log('[+] SystemProperties.get filtered');
    } catch (e) {}
  }

  if (CFG.java_file) {
    try {
      var File = Java.use('java.io.File');
      var bl = ['su', 'superuser', 'magisk', 'busybox', 'xposed', 'frida'];
      File.exists.implementation = function () {
        var p = String(this.getAbsolutePath()).toLowerCase();
        for (var i = 0; i < bl.length; i++) if (p.indexOf(bl[i]) >= 0) return false;
        return this.exists();
      };
      console.log('[+] File.exists blacklist');
    } catch (e) {}
  }

  if (CFG.java_runtime) {
    try {
      var Runtime = Java.use('java.lang.Runtime');
      Runtime.exec.overload('java.lang.String').implementation = function (cmd) {
        if (String(cmd).indexOf('su') >= 0) {
          console.log('[blocked] Runtime.exec ' + cmd);
          throw Java.use('java.io.IOException').$new('denied');
        }
        return this.exec(cmd);
      };
      console.log('[+] Runtime.exec filtered');
    } catch (e) {}
  }

  console.log('[*] anti_anti loaded');
});
