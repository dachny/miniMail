#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace minimail::dns {

struct MxRecord {
    uint16_t priority = 0;
    std::string host;
};

// Возвращает отсортированный по приоритету список MX-хостов (если MX нет — fallback на сам домен)
std::vector<MxRecord> resolve_mx(const std::string& domain);

} // namespace minimail::dns