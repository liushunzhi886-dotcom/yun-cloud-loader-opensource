# Local mock test

1. Build a harmless payload ELF (on Linux/aarch64,`gcc -static -o /tmp/hello hello.c`；Android 上可用 NDK 编译任意返回 0 的小程序)。
2. Start the mock server:

   ```sh
   python3 tests/mock_server.py --port 8123 --payload /tmp/hello
   ```

3. Build a test loader pointed at the mock config:

   ```sh
   g++ -std=c++17 -O2 -DYUN_CONFIG_URL='"http://127.0.0.1:8123/main.json"' \
       -o yun-test src/main.cpp src/http.cpp
   TERM=xterm ./yun-test
   ```

Expected output (besides `clear` escape sequences):

```
云端公告：mock
本地版本: 1021
云端版本: 1021
全网累计执行: 123 次
----------------------------------------
HELLO_FROM_PAYLOAD
```

退出码为 0。

> 本重实现会在子进程结束后才删除临时 ELF，因此在 proot 与真机 Android 上都能正常完成上述测试。
