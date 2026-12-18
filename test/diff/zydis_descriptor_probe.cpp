// Test-only bearer for the generated descriptor resolver.  It deliberately
// links neither Xendiza nor Zydis: each input line contains only a mode and
// bounded instruction bytes, and output is the isolated result word plus the
// verification trace.  The Python verifier owns all expected values.

#include "descriptor_resolver.hpp"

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

} // namespace

int main() {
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
        std::cout << word << ' ' << trace.path_ordinal << ' '
                  << static_cast<unsigned>(trace.match_count) << ' '
                  << static_cast<unsigned>(trace.fallback_pass) << ' '
                  << trace.length << ' ' << (trace.resolved ? 1 : 0) << '\n';
    }
    return 0;
}
