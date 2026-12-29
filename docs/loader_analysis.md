# 脱壳后加载器分析

脱壳产物：`reference/unpacked.elf`（入口 `0x2add0`，init_array `0x8a8a0`，4 个构造函数）。

## 关键函数

| 地址 | 作用 |
| --- | --- |
| `0x2add0` | `_start`，调用 `__libc_init(raw_args, nullptr, main)` |
| `0x2e39c` | `main` |
| `0x3b900` | 静态初始化：设置本地版本 `"1021"` 与配置 URL 全局 `std::string` |
| `0x3c6d4` | `std::string` 拼接 / 追加 |
| `0x2af54` | 读取配置 URL 对应文本（内部调用 `0x2b0a4`，超时 10 秒） |
| `0x2b0a4` | 纯 socket HTTP/1.1 客户端（`getaddrinfo/socket/connect/sendto/recvfrom`） |
| `0x2c718` | 正则提取 JSON 字段（字符串或裸值） |
| `0x2cf70` | 只保留数字并转整数 |
| `0x2f870` / `0x2f908` | 字符串相等 / 子串查找 |
| `0x2d0a8` | 强制更新：下载、校验 ELF、写 `<self>.new`、rename、`execl` 重启 |
| `0x2d9f0` | 正常启动：下载 `check_url`、写 `.rl_<pid>.tmp`、`fork + execve` |
| `0x2d820` | 更新下载进度回调 |
| `0x2d758` | 输出换行并 flush |
| `0x2f7e0` | `SIGINT`/`SIGTERM` 处理：清理后 `_exit(128+sig)` |
| `0x2f800` | 杀掉子进程及进程组、`waitpid` |
| `0x2f854` | 删除全局临时文件 |

## 常量与字符串

- 配置地址：`http://download.zzyo.top/main.json`
- 本地版本：`1021`
- 临时目录候选：`/data/local/tmp`、`$TMPDIR`、`/tmp`、`.`
- 临时文件名：`.rl_<pid>.tmp`；子进程 `argv[0]`：`.rl_runner`
- 子进程环境：`LANG=zh_CN.UTF-8`、`LC_ALL=zh_CN.UTF-8`、`PATH=/sbin:/system/bin:/system/xbin:/data/local/tmp`
- 配置字段：`latest_version`、`enable_run`、`force_update`、`check_url`、`counter_url`、`notice_message`、`update_url`
- 版本比较：仅保留版本字符串中的十进制数字后转整数；`1021` > `1021` 为假，所以当前线上配置会走正常启动路径。

## 控制流（main）

```
设置 locale/env，清屏，注册信号与 atexit，清理旧 .rl_<pid>.tmp
GET main.json (10s)
若响应为空：打印“连接云端配置文件失败，请检查网络连接！”并返回 1
提取 7 个 JSON 字段
若 enable_run ∈ {"0","false"}：
    打印维护提示；若 notice_message 有效则打印“维护公告：...”；返回 1
local = to_int("1021"); cloud = to_int(latest_version 或 1021)
若 local < cloud：
    force_update 为 "true"/"1"：
        若 update_url 无效/非 http：提示“当前版本过低，请更新后继续！”返回 1
        否则提示自动更新并调用 force_update(update_url)，失败后再提示并返回 1
    否则：打印“提示 检测到新版本 ... 建议及时更新体验”，继续往下
若 notice_message 有效：
    打印“云端公告：...”
    GET counter_url (10s)，提取 value
打印本地/云端版本与分隔线
校验 check_url：非空、非 null、非 #、以 http 开头；否则提示并返回 1
run_cloud_program(check_url)：成功返回 0，否则提示“云端程序加载或执行失败...”返回 1
```

## run_cloud_program 细节

1. `GET check_url`（超时 30 秒，无进度回调）。
2. 空响应 → `提示：从云端下载的二进制数据为空或下载超时。`
3. 非 ELF 魔数 → `提示：下载内容不是有效的 ELF 可执行文件。`
4. 选择可写目录：`/data/local/tmp` → `$TMPDIR` → `/tmp` → `.`；都不行 → `提示：没有可写的目录。`
5. 临时文件 `<dir>/.rl_<pid>.tmp`，`open(..., O_WRONLY|O_CREAT|O_TRUNC, 0777)`，写入，`chmod 0777`。
6. `pipe` + `fcntl`（读端非阻塞、写端 CLOEXEC），`fork`：
   - 子进程直接 `execve(tmp, {".rl_runner", NULL}, envp)`，失败 `_exit(127)`；
   - 父进程最多循环 100 次：`waitpid(WNOHANG)`，未退出则 `poll` 读端 100ms；检测到管道 EOF/错误就提前结束循环；等待子进程结束后 `unlink(tmp)`（原实现顺序为 `unlink` 再等待；本重实现为避免 proot 等环境在 `execve` 后重新打开文件竞态，把删除放到等待之后）。
7. 返回值对应原程序：若因管道提前结束，要求 `status == 0`；若子进程已退出，则要求 `WIFEXITED(status) && WEXITSTATUS(status) != 127`。

## 强制更新 0x2d0a8 细节

- `readlink("/proc/self/exe")` 取自身路径；失败 → `错误：无法获取自身路径。` 并返回。
- 下载 `update_url`（超时 120 秒，进度回调绘制 `下载更新中 [=== ] xx% (KB/KB)`）。
- 空 → `\n错误：新版本下载失败或超时。`；非 ELF → `\n错误：下载内容不是有效的 ELF 可执行文件。`
- `putchar('\r')` + `fflush`，打印 `下载完成, 写入新版本...`
- 写 `<self>.new`，`chmod 0777`，`rename(tmp, self)`；rename 失败则删除临时文件并输出 `错误：替换当前脚本失败 (errno=N)。`
- 成功后打印 `更新完成, 1 秒后重启新版本...`，`sleep(1)`，`execl(self, self, NULL)`；失败输出 `错误：重启失败 (errno=N)。`
