# 「云」云端脚本加载器（开源还原）

本仓库是对附件 `「云」和平通杀人脸.rc`（SHA-256 `d1625d60…`）的逆向还原与源码重建。

原文件不是普通的脚本，而是经过 **ELFHARD** 加壳的 Android ARM64 ELF。脱壳后可以看到，它本身是一个 C++ 编写的**云端启动器**：读取云端 JSON 配置、做版本/维护判断、显示公告与执行次数、按 `check_url` 下载真正的业务 ELF，并用 `.rl_runner` 作为 `argv[0]` 执行。

> 真正的业务程序并不在这个 `.rc` 里，而是运行时从 `check_url` 下载的另一个 ELF。本仓库还原的是附件这一层的加载器；下载到的负载不在仓库内。

## 仓库内容

| 路径 | 说明 |
| --- | --- |
| `src/main.cpp` | 加载器主逻辑（配置、版本、更新、下载与执行）的 C++17 重实现 |
| `src/http.h`, `src/http.cpp` | 原程序使用的纯 HTTP/1.1 客户端（仅 http，默认 80 端口） |
| `tools/elfhard_unpack.py` | 基于 Unicorn 的通用 ELFHARD 脱壳器 |
| `docs/elfhard.md` | ELFHARD 壳结构、加密流程与元数据字段说明 |
| `docs/loader_analysis.md` | 脱壳后加载器的函数地址、字符串和控制流分析 |
| `reference/original.rc` | 用户提供的原始文件 |
| `reference/unpacked.elf` | 用 `tools/elfhard_unpack.py` 还原出的干净 ELF |
| `reference/SHA256SUMS` | 原始文件与还原 ELF 的校验和 |
| `build.sh` | 主机 / Android NDK 构建脚本 |

## 原程序行为（脱壳后）

1. 设置区域为 `zh_CN.UTF-8`，`LANG/LC_ALL=zh_CN.UTF-8`，执行 `system("clear")`。
2. 注册 `SIGINT`/`SIGTERM` 处理与 `atexit`：杀掉子进程、删除临时文件。
3. 清理 `/data/local/tmp` 与 `/tmp` 中残留的 `.rl_<pid>.tmp`（用 `kill(pid,0)` + `ESRCH` 判断是否残留）。
4. `GET http://download.zzyo.top/main.json`（超时 10 秒），正则提取字段：
   `latest_version`、`enable_run`、`force_update`、`check_url`、`counter_url`、`notice_message`、`update_url`。
5. `enable_run` 为 `"0"` / `"false"` → 打印“系统正在维护中，请稍后再试！”并退出。
6. 本地版本硬编码为 `"1021"`；比较时只保留字符串中的数字再转整数。
7. 若云端版本号更大：
   - `force_update` 为 `"true"` / `"1"` 时要求 `update_url` 以 `http` 开头，否则提示更新后退出；
   - 强制更新：下载到内存（超时 120 秒，显示进度），校验 ELF 魔数，写入 `<自身路径>.new`，`chmod 0777`，`rename` 覆盖自身，`sleep(1)`，`execl` 重启；失败则提示并退出。
   - 非强制更新：只打印“检测到新版本，建议及时更新体验”，随后仍走正常启动路径。
8. 正常路径：
   - 若 `notice_message` 非空且不是 `null`，先打印“云端公告：…”；再请求 `counter_url`，提取 `value` 后打印“全网累计执行: N 次”；
   - 打印“本地版本: 1021 / 云端版本: X / ----------------------------------------”；
   - 校验 `check_url`（非空、非 `null`、非 `#`、以 `http` 开头）；
   - 下载 `check_url`（超时 30 秒），校验 ELF 魔数；临时目录优先 `/data/local/tmp`，其次 `TMPDIR`、`/tmp`、`.`；
   - 写入 `.rl_<pid>.tmp`，`chmod 0777`；`pipe` + `fork` + `execve(tmp, {".rl_runner", nullptr}, {LANG, LC_ALL, PATH})`；
   - 父进程轮询 `waitpid` + `poll` 最多约 10 秒，等待子进程结束后删除临时文件（原实现先 `unlink` 再等待，本重实现把 `unlink` 放到后面，避免 proot/旧链接器在 `execve` 后重新打开文件时产生竞态）；成功条件对应原程序对退出码的判断。

## 构建

需要 C++17 编译器。Android 上建议使用 NDK（r24+）：

```sh
# 主机（glibc/Linux）验证
./build.sh

# Android ARM64（产物可直接放到手机上运行）
export ANDROID_NDK_HOME=/path/to/android-ndk
./build.sh
# 或者手动指定编译器：
CXX=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang++ ./build.sh
```

产物在 `dist/yun-loader`。

> 默认配置地址与原程序一致，为 `http://download.zzyo.top/main.json`。
> 测试时可通过编译宏覆盖：`-DYUN_CONFIG_URL='"http://127.0.0.1:8080/main.json"'`。

## 脱壳

依赖 Python 3 与 `unicorn`：

```sh
pip install unicorn
python3 tools/elfhard_unpack.py reference/original.rc -o unpacked.elf
# 输出：
#   entry          : 0x2add0
#   init_array     : 0x8a8a0 (4 entries)
```

也可以用它处理同一个壳保护的其它样本（例如运行原程序时从 `check_url` 下载到的负载 ELF）。`--dump-memory` 会额外保存低地址内存镜像。

## 测试

`tests/` 下提供了一个本地 mock 服务器脚本。启动它并编译测试版加载器即可离线验证配置获取、版本显示、计数与下载执行流程，详见 `tests/README.md`。

## 说明

- 原程序大量使用 Android 特性（`/data/local/tmp`、`/proc/self/exe`、`system("clear")`、`execve` 临时 ELF），在非 Android 的 Linux 上行为可能略有差异。
- 原文件中原作者自带的常量、文案、接口地址均按原样保留。
- 唯一有意的实现差异：临时负载文件在子进程结束后才 `unlink`（原因见上）。
- 本项目为行为等价的清洁室重实现，不包含下载负载的逻辑。

## 许可

MIT，见 `LICENSE`。
