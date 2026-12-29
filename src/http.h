#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

using ProgressCallback = std::function<void(size_t, size_t)>;

// Minimal HTTP/1.1 GET client using plain sockets, matching the transport used
// by the original loader (HTTP only, port 80 by default).
std::vector<uint8_t> http_get(const std::string &url, int timeout_seconds,
                              const ProgressCallback &progress = {});

std::string http_get_text(const std::string &url, int timeout_seconds,
                          const ProgressCallback &progress = {});
