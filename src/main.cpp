// 「云」云端脚本加载器 — clean-room C++ reconstruction
//
// Behavioural reconstruction of the Android AArch64 ELF whose original file
// name was "「云」和平通杀人脸.rc".  The binary is only a launcher: it fetches
// a JSON configuration from the cloud, checks versions, reports the global run
// counter, downloads the real payload ELF from check_url and executes it from
// a temporary .rl_<pid>.tmp file.
//
// The original was built with clang/libc++ (Android NDK); this source is
// portable C++17 and has been tested on Android NDK and glibc/Linux hosts.

#include "http.h"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <clocale>
#include <iostream>
#include <poll.h>
#include <regex>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#ifndef YUN_CONFIG_URL
#define YUN_CONFIG_URL "http://download.zzyo.top/main.json"
#endif

namespace {

constexpr const char kLocalVersion[] = "1021";
constexpr int kConfigTimeoutSec = 10;
constexpr int kPayloadTimeoutSec = 30;
constexpr int kUpdateTimeoutSec = 120;

constexpr const char kPathEnv[] =
    "PATH=/sbin:/system/bin:/system/xbin:/data/local/tmp";

char g_temp_path[256] = {0};
pid_t g_child_pid = 0;

// --- small helpers ---------------------------------------------------------

bool starts_with(const std::string &s, const char *prefix) {
    const size_t n = std::strlen(prefix);
    return s.size() >= n && s.compare(0, n, prefix) == 0;
}

// Mirrors the original helper that keeps only decimal digits, then parses
// them like atoi/strtol.  e.g. "v1021-beta" -> 1021.
int to_int_digits(const std::string &s) {
    std::string digits;
    for (unsigned char c : s) {
        if (c >= '0' && c <= '9') digits.push_back(static_cast<char>(c));
    }
    if (digits.empty()) return 0;
    return static_cast<int>(std::strtol(digits.c_str(), nullptr, 10));
}

// The original extracts JSON fields with a regular expression rather than a
// full parser.  It matches both quoted strings and bare values (the counter
// endpoint returns {"value":258177}).
std::string json_get(const std::string &json, const std::string &key) {
    try {
        std::regex quoted("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
        std::smatch m;
        if (std::regex_search(json, m, quoted)) return m[1].str();
        std::regex bare("\"" + key + "\"\\s*:\\s*([^,}\\s]*)");
        if (std::regex_search(json, m, bare)) {
            std::string v = m[1].str();
            if (v.size() >= 2 && v.front() == '"' && v.back() == '"') {
                v = v.substr(1, v.size() - 2);
            }
            return v;
        }
    } catch (const std::regex_error &) {
    }
    return "";
}

bool is_false_or_null(const std::string &s) {
    return s.empty() || s == "null";
}

// --- cleanup / signal handling --------------------------------------------

void cleanup_children() {
    if (g_child_pid >= 1) {
        kill(g_child_pid, SIGKILL);
        kill(-g_child_pid, SIGKILL);
        waitpid(g_child_pid, nullptr, WNOHANG);
        g_child_pid = 0;
    }
}

void cleanup_temp() {
    if (g_temp_path[0] != '\0') {
        unlink(g_temp_path);
    }
}

void on_signal(int sig) {
    cleanup_children();
    cleanup_temp();
    _exit(128 + sig);
}

// Remove stale .rl_<pid>.tmp files left behind by earlier crashes/terminations.
void cleanup_old_runners() {
    static const char *dirs[] = {"/data/local/tmp", "/tmp"};
    for (const char *dir : dirs) {
        DIR *d = opendir(dir);
        if (!d) continue;
        struct dirent *ent;
        while ((ent = readdir(d)) != nullptr) {
            std::string name = ent->d_name;
            if (name.compare(0, 4, ".rl_") != 0) continue;
            int pid = 0;
            if (std::sscanf(name.c_str() + 4, "%d", &pid) != 1 || pid < 1) continue;
            if (kill(pid, 0) == 0) continue;  // process still alive
            if (errno != ESRCH) continue;
            std::string path = std::string(dir) + "/" + name;
            unlink(path.c_str());
        }
        closedir(d);
    }
}

// --- console helpers -------------------------------------------------------

void println(const std::string &s) {
    std::cout << s << std::endl;
}

void print_errno(const std::string &prefix) {
    std::cout << prefix << errno << ")。" << std::endl;
}

// --- download progress (only used by the forced-update download) ----------

void progress_callback(size_t got, size_t total) {
    if (total == 0) {
        std::printf("\r下载更新中 ... %zuKB", got >> 10);
        std::fflush(stdout);
        return;
    }
    unsigned percent = total ? static_cast<unsigned>((got * 100) / total) : 0;
    if (percent > 100) percent = 100;
    std::printf("\r下载更新中 [");
    for (int i = 0; i < 20; ++i) {
        bool filled = percent > static_cast<unsigned>(i * 5);
        std::printf("%s", filled ? "=" : " ");
    }
    std::printf("] %3d%% (%zuKB/%zuKB)", static_cast<int>(percent), got >> 10,
                total >> 10);
    std::fflush(stdout);
    if (got >= total) std::putchar('\n');
}

// --- download / execute helpers -------------------------------------------

bool write_all(int fd, const uint8_t *data, size_t size) {
    size_t off = 0;
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool is_elf(const std::vector<uint8_t> &data) {
    return data.size() >= 4 && data[0] == 0x7f && data[1] == 'E' &&
           data[2] == 'L' && data[3] == 'F';
}

// Download and run the payload from check_url.
bool run_cloud_program(const std::string &url) {
    std::vector<uint8_t> data = http_get(url, kPayloadTimeoutSec);
    if (data.empty()) {
        println("提示：从云端下载的二进制数据为空或下载超时。");
        return false;
    }
    if (!is_elf(data)) {
        println("提示：下载内容不是有效的 ELF 可执行文件。");
        return false;
    }

    std::string dir;
    const char *tmpdir_env = std::getenv("TMPDIR");
    if (access("/data/local/tmp", W_OK) == 0) {
        dir = "/data/local/tmp";
    }
    if (dir.empty() && tmpdir_env && access(tmpdir_env, W_OK) == 0) {
        dir = tmpdir_env;
    }
    if (dir.empty()) {
        if (access("/tmp", W_OK) == 0) {
            dir = "/tmp";
        } else if (access(".", W_OK) == 0) {
            dir = ".";
        }
    }
    if (dir.empty()) {
        println("提示：没有可写的目录。");
        return false;
    }

    std::string tmp_path = dir + "/.rl_" + std::to_string(getpid()) + ".tmp";
    std::snprintf(g_temp_path, sizeof(g_temp_path), "%s", tmp_path.c_str());

    int fd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0777);
    if (fd < 0) {
        print_errno("提示：本地文件创建失败 (errno=");
        g_temp_path[0] = '\0';
        return false;
    }
    if (!write_all(fd, data.data(), data.size())) {
        close(fd);
        unlink(tmp_path.c_str());
        g_temp_path[0] = '\0';
        println("提示：本地文件写入失败。");
        return false;
    }
    close(fd);
    chmod(tmp_path.c_str(), 0777);

    int pipefd[2] = {-1, -1};
    if (pipe(pipefd) != 0) {
        pipefd[0] = pipefd[1] = -1;
    } else {
        fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
        fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);
    }

    pid_t pid = fork();
    if (pid == 0) {
        char *argv[] = {const_cast<char *>(".rl_runner"), nullptr};
        char *envp[] = {const_cast<char *>("LANG=zh_CN.UTF-8"),
                        const_cast<char *>("LC_ALL=zh_CN.UTF-8"),
                        const_cast<char *>(kPathEnv), nullptr};
        execve(tmp_path.c_str(), argv, envp);
        _exit(127);
    }
    if (pid < 0) {
        if (pipefd[0] >= 0) close(pipefd[0]);
        if (pipefd[1] >= 0) close(pipefd[1]);
        unlink(tmp_path.c_str());
        g_temp_path[0] = '\0';
        return false;
    }

    if (pipefd[1] >= 0) close(pipefd[1]);
    g_child_pid = pid;

    int status = 0;
    bool early_break = false;
    bool child_exited = false;
    for (int i = 0; i < 100; ++i) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            child_exited = true;
            break;
        }
        if (pipefd[0] >= 0) {
            struct pollfd pfd {};
            pfd.fd = pipefd[0];
            pfd.events = POLLIN;
            int pr = poll(&pfd, 1, 100);
            if (pr >= 1 && (pfd.revents & POLLIN)) {
                char ch;
                ssize_t n = read(pipefd[0], &ch, 1);
                if (n == 0) {
                    early_break = true;
                    break;
                }
                if (n < 0 && errno != EINTR && errno != EAGAIN) {
                    early_break = true;
                    break;
                }
            }
        }
    }
    if (pipefd[0] >= 0) close(pipefd[0]);

    bool ok;
    if (early_break || !child_exited) {
        waitpid(pid, &status, 0);
        ok = (status & 0xff7f) == 0;
    } else if (!WIFEXITED(status)) {
        ok = false;
    } else {
        ok = WEXITSTATUS(status) != 127;
    }
    g_child_pid = 0;
    // The original unlinks before blocking in waitpid(); we unlink after the
    // child has finished so that loaders which re-open the image after exec
    // (proot, some older linkers) do not race with the removal.
    unlink(tmp_path.c_str());
    g_temp_path[0] = '\0';
    return ok;
}

// Download update_url and replace the current executable (force_update path).
void force_update(const std::string &url) {
    char self_buf[1024];
    ssize_t n = readlink("/proc/self/exe", self_buf, sizeof(self_buf) - 1);
    if (n <= 0) {
        println("错误：无法获取自身路径。");
        return;
    }
    self_buf[n] = '\0';
    std::string self_path(self_buf);

    println("「强制更新」 开始下载新版本...");
    std::vector<uint8_t> data = http_get(url, kUpdateTimeoutSec, progress_callback);
    if (data.empty()) {
        println("\n错误：新版本下载失败或超时。");
        return;
    }
    if (!is_elf(data)) {
        println("\n错误：下载内容不是有效的 ELF 可执行文件。");
        return;
    }

    std::putchar('\r');
    std::fflush(stdout);
    println("下载完成, 写入新版本...");

    std::string tmp_path = self_path + ".new";
    int fd = open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0777);
    if (fd < 0) {
        print_errno("错误：临时文件创建失败 (errno=");
        return;
    }
    if (!write_all(fd, data.data(), data.size())) {
        close(fd);
        unlink(tmp_path.c_str());
        println("错误：新版本写入失败。");
        return;
    }
    close(fd);
    chmod(tmp_path.c_str(), 0777);
    if (rename(tmp_path.c_str(), self_path.c_str()) != 0) {
        int e = errno;
        unlink(tmp_path.c_str());
        errno = e;
        print_errno("错误：替换当前脚本失败 (errno=");
        return;
    }

    println("更新完成, 1 秒后重启新版本...");
    sleep(1);
    execl(self_path.c_str(), self_path.c_str(), static_cast<char *>(nullptr));
    print_errno("错误：重启失败 (errno=");
}

// --- main ------------------------------------------------------------------

}  // namespace

int main() {
    std::setlocale(LC_ALL, "zh_CN.UTF-8");
    setenv("LANG", "zh_CN.UTF-8", 1);
    setenv("LC_ALL", "zh_CN.UTF-8", 1);
    if (system("clear") != 0) {
        // ignore failure (e.g. no TERM in non-interactive runs)
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    std::atexit(cleanup_children);
    std::atexit(cleanup_temp);

    cleanup_old_runners();

    std::string json = http_get_text(YUN_CONFIG_URL, kConfigTimeoutSec);
    if (json.empty()) {
        println("连接云端配置文件失败，请检查网络连接！");
        return 1;
    }

    const std::string latest_version = json_get(json, "latest_version");
    const std::string enable_run = json_get(json, "enable_run");
    const std::string force_update_flag = json_get(json, "force_update");
    const std::string check_url = json_get(json, "check_url");
    const std::string counter_url = json_get(json, "counter_url");
    const std::string notice_message = json_get(json, "notice_message");
    const std::string update_url = json_get(json, "update_url");

    // enable_run is "0" or "false" while the service is under maintenance.
    if (enable_run == "0" || enable_run == "false") {
        println("系统正在维护中，请稍后再试！");
        if (!is_false_or_null(notice_message)) {
            std::cout << "维护公告：" << notice_message << std::endl;
        }
        return 1;
    }

    std::string cloud_version = latest_version;
    if (cloud_version.empty()) cloud_version = kLocalVersion;

    const int local_num = to_int_digits(kLocalVersion);
    const int cloud_num = to_int_digits(cloud_version);

    if (!is_false_or_null(notice_message)) {
        std::cout << "云端公告：" << notice_message << std::endl;
    }

    if (local_num < cloud_num) {
        const bool forced = force_update_flag == "true" || force_update_flag == "1";
        if (forced) {
            if (is_false_or_null(update_url) || !starts_with(update_url, "http")) {
                std::cout << "「强制更新」 检测到新版本 「" << cloud_version
                          << "」，当前版本过低，请更新后继续！" << std::endl;
                return 1;
            }
            std::cout << "\n「强制更新」 检测到新版本 「" << cloud_version
                      << "」，当前版本过低，正在自动更新...\n"
                      << std::endl;
            force_update(update_url);
            println("错误：自动更新失败，请稍后再试！");
            return 1;
        }
        std::cout << "「提示」 检测到新版本 「" << cloud_version
                  << "」，建议及时更新体验。\n"
                  << std::endl;
        // fall through to the normal run path, like the original
    }

    std::string counter_value;
    if (!is_false_or_null(notice_message)) {
        std::string counter_resp = http_get_text(counter_url, kConfigTimeoutSec);
        counter_value = json_get(counter_resp, "value");
    }

    std::cout << "本地版本: " << kLocalVersion << std::endl;
    std::cout << "云端版本: " << cloud_version << std::endl;
    if (!counter_value.empty()) {
        std::cout << "全网累计执行: " << counter_value << " 次" << std::endl;
    }
    println("----------------------------------------");

    if (is_false_or_null(check_url) || check_url == "#" ||
        !starts_with(check_url, "http")) {
        println("错误：云端加载地址无效或为空，请联系管理员！");
        return 1;
    }

    if (run_cloud_program(check_url)) return 0;
    println("错误：云端程序加载或执行失败，请稍后再试！");
    return 1;
}
