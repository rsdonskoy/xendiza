// Test-only bearer for the generated descriptor resolver.  It deliberately
// links neither Xendiza nor Zydis: each input line contains only a mode and
// bounded instruction bytes, and output is the isolated result word plus the
// verification trace.  The Python verifier owns all expected values.

#define XENDIZA_ZYDIS_DESCRIPTOR_AUDIT 1
#include "descriptor_resolver.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int check_dispatch() {
    namespace desc = xendiza::zydis_descriptor;
    // Exercise the dispatch keys and all ModR/M values, including SIB base 5.
    // Tracing bypasses specialization and retains the generic error priority.
    constexpr uint8_t prefixes[] = {0, 0x66, 0x67, 0xF0, 0xF2, 0xF3,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F};
    for (uint8_t mode : {32, 64}) {
        for (uint8_t prefix : prefixes) {
            const bool rex = (prefix & 0xF0) == 0x40;
            if (rex && mode == 32) continue;
            std::array<uint8_t, 15> bytes{};
            bytes[0] = prefix;
            unsigned hits = 0;
            for (unsigned slot = 0; slot < 512; ++slot) {
                unsigned pos = prefix ? 1 : 0;
                if (slot >= 256) bytes[pos++] = 0x0F;
                bytes[pos++] = static_cast<uint8_t>(slot);
                bytes[pos + 1] = 0x25;
                for (unsigned m = 0; m < 256; ++m) {
                    bytes[pos] = static_cast<uint8_t>(m);
                    const auto fast = desc::detail::try_legacy(bytes.data(), bytes.size(), mode);
                    if (fast) ++hits;
                    desc::Trace trace;
                    const auto expected = desc::resolve(bytes.data(), bytes.size(), mode, &trace);
                    const auto length = desc::length(expected);
                    if ((fast && fast != expected)
                            || expected != desc::detail::resolve_impl(bytes.data(), bytes.size(), mode, nullptr)
                            || (length && (expected != desc::resolve(bytes.data(), length, mode)
                                || desc::resolve(bytes.data(), length - 1, mode)
                                    != desc::resolve(bytes.data(), length - 1, mode, &trace)))) {
                        std::cerr << "dispatch mismatch mode=" << unsigned(mode)
                                  << " prefix=" << unsigned(prefix) << " slot=" << slot
                                  << " modrm=" << m << '\n';
                        return 3;
                    }
                }
            }
            if ((rex || prefix == 0 || prefix == 0x66) && !hits) return 4;
        }
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string(argv[1]) == "--check-dispatch") return check_dispatch();
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto separator = line.find('\t');
        if (separator == std::string::npos) return 2;
        unsigned mode = 0;
        try {
            std::size_t consumed = 0;
            mode = std::stoul(line.substr(0, separator), &consumed);
            if (consumed != separator) return 2;
        } catch (...) {
            return 2;
        }
        if (mode > 255) return 2;
        std::string hex = line.substr(separator + 1);
        if (hex == "-") hex.clear();
        if (hex.size() % 2 != 0 || hex.size() > 64) return 2;
        std::vector<std::uint8_t> bytes;
        bytes.reserve(hex.size() / 2);
        for (std::size_t i = 0; i < hex.size(); i += 2) {
            const int high = hex_nibble(hex[i]);
            const int low = hex_nibble(hex[i + 1]);
            if (high < 0 || low < 0) return 2;
            bytes.push_back(static_cast<std::uint8_t>((high << 4) | low));
        }
        xendiza::zydis_descriptor::Trace trace;
        const auto word = xendiza::zydis_descriptor::resolve(
            bytes.data(), bytes.size(), static_cast<std::uint8_t>(mode), &trace);
        // Tracing walks the original rules. Check the production dispatch
        // against that independent path for every inventory and negative case.
        if (word != xendiza::zydis_descriptor::resolve(
                bytes.data(), bytes.size(), static_cast<std::uint8_t>(mode))) {
            std::cerr << "dispatch mismatch " << line << '\n';
            return 3;
        }
        std::cout << word << ' ' << trace.path_ordinal << ' '
                  << static_cast<unsigned>(trace.match_count) << ' '
                  << static_cast<unsigned>(trace.fallback_pass) << ' '
                  << trace.length << ' ' << (trace.resolved ? 1 : 0) << '\n';
    }
    return 0;
}
