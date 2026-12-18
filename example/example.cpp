#include <xendiza/xendiza.hpp>

#include <filesystem>
#include <fstream>
#include <gsl/span>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>

namespace {

auto LoadFileBytes(const std::string& path) -> std::vector<uint8_t>
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

auto FormatInstruction(const xendiza::DecodedInstruction& di) -> std::string
{
    std::ostringstream oss;
    if (di.is_isa_only()) {
        oss << "isa_only isa=" << static_cast<unsigned>(di.isa());
        return oss.str();
    }

    oss << "full instruction=" << static_cast<unsigned>(di.opcode())
        << " isa=" << static_cast<unsigned>(di.isa());
    for (uint8_t i = 0; i < di.operand_count(); ++i) {
        oss << " op" << static_cast<unsigned>(i) << '='
            << static_cast<unsigned>(di.operand(i));
    }
    return oss.str();
}

void PrintDecoded(const size_t offset, const uint8_t* bytes, const xendiza::DecodedInstruction& di)
{
    std::ostringstream hex_bytes;
    for (uint8_t i = 0; i < di.length(); ++i) {
        if (i > 0) hex_bytes << ' ';
        hex_bytes << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(bytes[i]);
    }

    std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0') << offset
              << "  " << std::left << std::setfill(' ') << std::setw(45) << hex_bytes.str()
              << "  len=" << std::right << std::dec << static_cast<int>(di.length())
              << "  " << FormatInstruction(di) << "\n";
}

template <size_t Bits>
void DecodeBuffer(const std::vector<uint8_t>& bytes, const std::string& mode_name)
{
    std::cout << "\n[" << mode_name << "]\n";

    size_t offset = 0;
    size_t decoded_count = 0;
    size_t error_count = 0;

    while (offset < bytes.size()) {
        const auto span = gsl::span<const uint8_t>(bytes.data() + offset, bytes.size() - offset);
        const auto di = xendiza::Disasm<Bits>(span);

        if (!di.valid()) {
            std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0') << offset
                      << "  error=" << std::dec
                      << static_cast<unsigned>(di.error()) << "\n";
            ++error_count;
            ++offset; // resync by 1 byte
            continue;
        }

        PrintDecoded(offset, bytes.data() + offset, di);
        ++decoded_count;
        offset += di.length();
    }

    std::cout << "decoded=" << decoded_count << " errors=" << error_count << "\n";
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3) {
        std::cerr << "usage: " << argv[0] << " <32|64> <shellcode_file_path>\n";
        return 1;
    }

    const std::string bits = argv[1];
    const std::string shellcode_path = argv[2];

    if (bits != "32" && bits != "64") {
        std::cerr << "invalid bitness: " << bits << " (expected 32 or 64)\n";
        return 1;
    }

    const auto bytes = LoadFileBytes(shellcode_path);
    if (bytes.empty()) {
        std::cerr << "failed to read shellcode file: " << shellcode_path << "\n";
        return 1;
    }

    std::cout << "disassembling: " << shellcode_path << "\n";
    std::cout << "bytes: " << bytes.size() << "\n";

    if (bits == "32") {
        DecodeBuffer<32>(bytes, "x86-32");
    } else {
        DecodeBuffer<64>(bytes, "x86-64");
    }
    return 0;
}
