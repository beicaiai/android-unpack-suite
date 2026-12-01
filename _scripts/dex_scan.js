// 内存 DEX 扫描 + 落盘（一代整体加密 / 通用采集）
// 用法: frida -U -f com.target.app -l dex_scan.js --no-pause
// 产出: /data/local/tmp/dex_t<N>_<addr>.dex  →  adb pull /data/local/tmp/
// 说明: 三次采样，因为壳常分阶段释放 dex；每次采样去重

Java.perform(function () {
  var MAGIC = '64 65 78 0a 30 33 35 00'; // dex\n035\0
  var seen = {};

  function scanOnce(tag) {
    var found = 0;
    Process.enumerateRanges('r--').forEach(function (r) {
      try {
        Memory.scanSync(r.base, r.size, MAGIC).forEach(function (m) {
          var addr = m.address;
          var key = addr.toString();
          if (seen[key]) return;

          var fsz;
          try { fsz = addr.add(0x20).readU32(); } catch (e) { return; }
          if (fsz < 0x70 || fsz > 64 * 1024 * 1024) return;

          var path = '/data/local/tmp/dex_' + tag + '_' + addr.toString(16) + '.dex';
          try {
            var f = new File(path, 'wb');
            f.write(addr.readByteArray(fsz));
            f.flush(); f.close();
            seen[key] = 1;
            found++;
            console.log('[+] ' + path + ' size=' + fsz);
          } catch (e) { console.log('[-] write fail: ' + e); }
        });
      } catch (e) {}
    });
    console.log('[*] ' + tag + ' new=' + found);
  }

  setTimeout(function () { scanOnce('t1'); }, 1500);
  setTimeout(function () { scanOnce('t2'); }, 5000);
  setTimeout(function () { scanOnce('t3'); }, 10000);
  setTimeout(function () { scanOnce('t4'); }, 18000);
});
