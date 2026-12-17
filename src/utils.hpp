#pragma once

#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <optional>
#include <sstream>
#include <string>
#include <unistd.h>

#include "protocol.hpp"

namespace fileshare {

inline void write_u16_be(uint8_t* dst, uint16_t v) {
    dst[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[1] = static_cast<uint8_t>(v & 0xFF);
}

inline uint16_t read_u16_be(const uint8_t* src) {
    return static_cast<uint16_t>((static_cast<uint16_t>(src[0]) << 8) |
                                 static_cast<uint16_t>(src[1]));
}

inline void write_u32_be(uint8_t* dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    dst[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    dst[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    dst[3] = static_cast<uint8_t>(v & 0xFF);
}

inline uint32_t read_u32_be(const uint8_t* src) {
    return (static_cast<uint32_t>(src[0]) << 24) |
           (static_cast<uint32_t>(src[1]) << 16) |
           (static_cast<uint32_t>(src[2]) << 8) |
           static_cast<uint32_t>(src[3]);
}

inline void write_u64_be(uint8_t* dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (56 - i * 8)) & 0xFF);
    }
}

inline uint64_t read_u64_be(const uint8_t* src) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | static_cast<uint64_t>(src[i]);
    }
    return v;
}

inline std::string format_bytes(uint64_t bytes) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);
    if (bytes >= (1ULL << 30)) {
        oss << (static_cast<double>(bytes) / static_cast<double>(1ULL << 30)) << " GiB";
    } else if (bytes >= (1ULL << 20)) {
        oss << (static_cast<double>(bytes) / static_cast<double>(1ULL << 20)) << " MiB";
    } else if (bytes >= (1ULL << 10)) {
        oss << (static_cast<double>(bytes) / static_cast<double>(1ULL << 10)) << " KiB";
    } else {
        oss << bytes << " B";
    }
    return oss.str();
}

inline std::string format_duration(double seconds) {
    if (seconds < 0.0) seconds = 0.0;
    uint64_t total = static_cast<uint64_t>(seconds);
    uint64_t h = total / 3600;
    uint64_t m = (total % 3600) / 60;
    uint64_t s = total % 60;
    std::ostringstream oss;
    if (h > 0) oss << h << "h:";
    oss << std::setfill('0') << std::setw(2) << m << "m:"
        << std::setfill('0') << std::setw(2) << s << "s";
    return oss.str();
}

inline std::string strip_quotes(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.erase(s.begin());
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    if (s.size() >= 2 &&
        ((s.front() == '\'' && s.back() == '\'') || (s.front() == '"' && s.back() == '"'))) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

// Strict filename sanitization to prevent path traversal (e.g. "../../.bashrc", "/etc/passwd").
inline std::optional<std::string> sanitize_filename(const std::string& raw) {
    if (raw.empty() || raw.size() > kMaxFilenameLen) return std::nullopt;
    for (char c : raw) {
        if (c == '\0' || c == '/' || c == '\\') return std::nullopt;
    }
    if (raw == "." || raw == "..") return std::nullopt;
    return raw;
}

inline std::string get_hostname_safe() {
    char buf[256] = {};
    if (::gethostname(buf, sizeof(buf) - 1) == 0) {
        buf[sizeof(buf) - 1] = '\0';
        return std::string(buf);
    }
    return "unknown-host";
}

}  // namespace fileshare
