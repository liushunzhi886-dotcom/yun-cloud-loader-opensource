#include "http.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <string>

namespace {

struct ParsedUrl {
    std::string host;
    int port = 80;
    std::string path = "/";
};

bool parse_url(const std::string &url, ParsedUrl &out) {
    const std::string prefix = "http://";
    if (url.compare(0, prefix.size(), prefix) != 0) return false;
    std::string rest = url.substr(prefix.size());
    size_t slash = rest.find('/');
    std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
    out.path = slash == std::string::npos ? "/" : rest.substr(slash);

    size_t at = authority.rfind('@');
    if (at != std::string::npos) authority = authority.substr(at + 1);

    size_t colon = authority.rfind(':');
    if (colon != std::string::npos && authority.find(']', colon) == std::string::npos) {
        std::string port_text = authority.substr(colon + 1);
        if (!port_text.empty()) {
            int p = 0;
            for (char c : port_text) {
                if (c < '0' || c > '9') return false;
                p = p * 10 + (c - '0');
                if (p > 65535) return false;
            }
            out.port = p;
        }
        authority = authority.substr(0, colon);
    }
    if (authority.empty()) return false;
    out.host = authority;
    return true;
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string trim(const std::string &s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

bool send_all(int fd, const std::string &data) {
    size_t off = 0;
    while (off < data.size()) {
        ssize_t n = send(fd, data.data() + off, data.size() - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<size_t>(n);
    }
    return true;
}

bool recv_more(int fd, std::string &buf) {
    char tmp[8192];
    ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
    if (n < 0) return false;
    if (n == 0) return false;
    buf.append(tmp, static_cast<size_t>(n));
    return true;
}

}  // namespace

std::vector<uint8_t> http_get(const std::string &url, int timeout_seconds,
                              const ProgressCallback &progress) {
    std::vector<uint8_t> body;
    ParsedUrl parsed;
    if (!parse_url(url, parsed)) return body;

    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    if (getaddrinfo(parsed.host.c_str(), nullptr, &hints, &res) != 0) return body;

    int fd = -1;
    for (struct addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) continue;
        struct timeval tv {};
        if (timeout_seconds > 0) {
            tv.tv_sec = timeout_seconds;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        }
        if (ai->ai_family == AF_INET) {
            reinterpret_cast<struct sockaddr_in *>(ai->ai_addr)->sin_port = htons(parsed.port);
        } else if (ai->ai_family == AF_INET6) {
            reinterpret_cast<struct sockaddr_in6 *>(ai->ai_addr)->sin6_port = htons(parsed.port);
        }
        if (connect(s, ai->ai_addr, ai->ai_addrlen) == 0) {
            fd = s;
            break;
        }
        close(s);
    }
    freeaddrinfo(res);
    if (fd < 0) return body;

    std::string request;
    request += "GET " + parsed.path + " HTTP/1.1\r\n";
    request += "Host: " + parsed.host + (parsed.port == 80 ? "" : ":" + std::to_string(parsed.port)) + "\r\n";
    request += "User-Agent: Mozilla/5.0\r\n";
    request += "Accept: */*\r\n";
    request += "Accept-Charset: utf-8\r\n";
    request += "Connection: close\r\n";
    request += "\r\n";
    if (!send_all(fd, request)) {
        close(fd);
        return body;
    }

    std::string raw;
    size_t header_end = std::string::npos;
    while (raw.size() < 128 * 1024) {
        if (!recv_more(fd, raw)) break;
        header_end = raw.find("\r\n\r\n");
        if (header_end != std::string::npos) break;
    }
    if (header_end == std::string::npos) {
        close(fd);
        return body;
    }

    std::string header = raw.substr(0, header_end);
    std::string leftover = raw.substr(header_end + 4);
    size_t line_end = header.find("\r\n");
    std::string status_line = line_end == std::string::npos ? header : header.substr(0, line_end);
    int status = 0;
    if (status_line.compare(0, 5, "HTTP/") == 0) {
        size_t sp = status_line.find(' ');
        if (sp != std::string::npos) status = atoi(status_line.c_str() + sp + 1);
    }
    if (status != 200) {
        close(fd);
        return body;
    }

    size_t content_length = 0;
    bool has_length = false;
    bool chunked = false;
    size_t pos = line_end == std::string::npos ? header.size() : line_end + 2;
    while (pos < header.size()) {
        size_t eol = header.find("\r\n", pos);
        std::string line = eol == std::string::npos ? header.substr(pos) : header.substr(pos, eol - pos);
        pos = eol == std::string::npos ? header.size() : eol + 2;
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = to_lower(trim(line.substr(0, colon)));
        std::string value = trim(line.substr(colon + 1));
        if (name == "content-length") {
            content_length = static_cast<size_t>(strtoull(value.c_str(), nullptr, 10));
            has_length = true;
        } else if (name == "transfer-encoding") {
            if (to_lower(value).find("chunked") != std::string::npos) chunked = true;
        }
    }

    if (chunked) {
        std::string data = leftover;
        size_t consumed = 0;
        size_t total = 0;
        for (;;) {
            size_t crlf = data.find("\r\n", consumed);
            while (crlf == std::string::npos) {
                if (!recv_more(fd, data)) break;
                crlf = data.find("\r\n", consumed);
            }
            if (crlf == std::string::npos) break;
            std::string size_text = data.substr(consumed, crlf - consumed);
            size_t semi = size_text.find(';');
            if (semi != std::string::npos) size_text = size_text.substr(0, semi);
            size_t chunk_size = static_cast<size_t>(strtoull(trim(size_text).c_str(), nullptr, 16));
            consumed = crlf + 2;
            if (chunk_size == 0) break;
            while (data.size() < consumed + chunk_size + 2) {
                if (!recv_more(fd, data)) break;
            }
            if (data.size() < consumed + chunk_size) break;
            body.insert(body.end(), data.begin() + static_cast<long>(consumed),
                        data.begin() + static_cast<long>(consumed + chunk_size));
            total += chunk_size;
            if (progress) progress(total, 0);
            consumed += chunk_size + 2;
        }
    } else if (has_length) {
        body.assign(leftover.begin(), leftover.end());
        if (body.size() > content_length) body.resize(content_length);
        while (body.size() < content_length) {
            char tmp[8192];
            size_t want = std::min(sizeof(tmp), content_length - body.size());
            ssize_t n = recv(fd, tmp, want, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            body.insert(body.end(), tmp, tmp + n);
            if (progress) progress(body.size(), content_length);
        }
    } else {
        body.assign(leftover.begin(), leftover.end());
        if (progress) progress(body.size(), 0);
        for (;;) {
            char tmp[8192];
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            body.insert(body.end(), tmp, tmp + n);
            if (progress) progress(body.size(), 0);
        }
    }
    close(fd);
    return body;
}

std::string http_get_text(const std::string &url, int timeout_seconds,
                          const ProgressCallback &progress) {
    std::vector<uint8_t> data = http_get(url, timeout_seconds, progress);
    return std::string(data.begin(), data.end());
}
