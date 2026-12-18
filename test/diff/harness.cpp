// Differential test harness for xendiza (public C/C++ APIs only).
//
// --single input:  mode TAB hexbytes TAB srcid
// --single output: srcid, then three API records in order C, C++ uint8 span,
// C++ std::byte span, then agreement.  Each API record has 15 fields:
//
//   word valid length error isa full isa_only opcode identity count
//   operand0 operand1 operand2 operand3 operand_huge
//
// All values are hexadecimal except booleans/counts, which are decimal.
// Raw ids are printed so the audit can derive names from the generated
// registries without depending on private headers.  The extra operand probes
// verify the public out-of-range behavior.
//
// Stream input:  mode TAB hexbytes TAB srcid TAB count
// Stream output: srcid TAB index TAB length TAB mnemonic-code TAB operands
// (linear sweep; stops after an error).

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <gsl/span>

#include <xendiza/xendiza.hpp>
#include <xendiza/xendiza_c.h>

namespace {

struct ApiFields {
    uint64_t word{};
    unsigned valid{};
    unsigned length{};
    unsigned error{};
    unsigned isa{};
    unsigned full{};
    unsigned isa_only{};
    unsigned opcode{};
    uint64_t identity{};
    unsigned count{};
    unsigned operands[6]{};
};

ApiFields Describe(xendiza_decoded_instruction_t r)
{
    ApiFields f;
    f.word = r.value;
    f.valid = xendiza_decoded_instruction_valid(r);
    f.length = xendiza_decoded_instruction_length(r);
    f.error = xendiza_decoded_instruction_error(r);
    f.isa = static_cast<unsigned>(xendiza_decoded_instruction_isa(r));
    f.full = xendiza_decoded_instruction_is_full(r);
    f.isa_only = xendiza_decoded_instruction_is_isa_only(r);
    f.opcode = static_cast<unsigned>(xendiza_decoded_instruction_opcode(r));
    f.identity = xendiza_decoded_instruction_id(r);
    f.count = xendiza_decoded_instruction_operand_count(r);
    for (size_t i = 0; i < 3; ++i) {
        f.operands[i] = static_cast<unsigned>(xendiza_decoded_instruction_operand(r, i));
    }
    f.operands[3] = static_cast<unsigned>(xendiza_decoded_instruction_operand(r, 3));
    f.operands[4] = static_cast<unsigned>(xendiza_decoded_instruction_operand(r, 0x10000));
    return f;
}

ApiFields Describe(const xendiza::DecodedInstruction& r)
{
    ApiFields f;
    f.word = r.value;
    f.valid = r.valid();
    f.length = r.length();
    f.error = static_cast<unsigned>(r.error());
    f.isa = static_cast<unsigned>(r.isa());
    f.full = r.is_full();
    f.isa_only = r.is_isa_only();
    f.opcode = static_cast<unsigned>(r.opcode());
    f.identity = r.instruction_id();
    f.count = r.operand_count();
    for (size_t i = 0; i < 3; ++i) {
        f.operands[i] = static_cast<unsigned>(r.operand(i));
    }
    f.operands[3] = static_cast<unsigned>(r.operand(3));
    f.operands[4] = static_cast<unsigned>(r.operand(0x10000));
    return f;
}

bool Same(const ApiFields& a, const ApiFields& b)
{
    if (a.word != b.word || a.valid != b.valid || a.length != b.length
        || a.error != b.error || a.isa != b.isa || a.full != b.full
        || a.isa_only != b.isa_only || a.opcode != b.opcode
        || a.identity != b.identity || a.count != b.count) {
        return false;
    }
    for (unsigned i = 0; i < 6; ++i) {
        if (a.operands[i] != b.operands[i]) return false;
    }
    return true;
}

struct Triple {
    ApiFields c;
    ApiFields u8;
    ApiFields bytes;
};

Triple DecodeAll(int mode, const uint8_t* data, size_t size)
{
    const auto c = mode == 64 ? xendiza_disasm64(data, size)
                              : xendiza_disasm32(data, size);
    const auto u8 = mode == 64
        ? xendiza::Disasm<64>(gsl::span<const uint8_t>(data, size))
        : xendiza::Disasm<32>(gsl::span<const uint8_t>(data, size));
    const auto* byte_data = reinterpret_cast<const std::byte*>(data);
    const auto bytes = mode == 64
        ? xendiza::Disasm<64>(gsl::span<const std::byte>(byte_data, size))
        : xendiza::Disasm<32>(gsl::span<const std::byte>(byte_data, size));
    return {Describe(c), Describe(u8), Describe(bytes)};
}

void PrintApi(const ApiFields& f)
{
    std::printf("\t%016llx\t%u\t%u\t%u\t%x\t%u\t%u\t%x\t%016llx\t%u"
                "\t%x\t%x\t%x\t%x\t%x",
        static_cast<unsigned long long>(f.word), f.valid, f.length, f.error,
        f.isa, f.full, f.isa_only, f.opcode,
        static_cast<unsigned long long>(f.identity), f.count,
        f.operands[0], f.operands[1], f.operands[2], f.operands[3],
        f.operands[4]);
}

int HexVal(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}

size_t HexBytes(const std::string& hex, uint8_t* out, size_t capacity)
{
    size_t n = 0;
    for (size_t i = 0; i + 1 < hex.size() && n < capacity; i += 2) {
        out[n++] = static_cast<uint8_t>((HexVal(hex[i]) << 4) | HexVal(hex[i + 1]));
    }
    return n;
}

int RunSingle()
{
    char buf[65536];
    while (std::fgets(buf, sizeof buf, stdin)) {
        std::string line(buf);
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
            line.pop_back();
        }
        if (line.empty()) continue;
        const auto t1 = line.find('\t');
        const auto t2 = t1 == std::string::npos ? t1 : line.find('\t', t1 + 1);
        if (t1 == std::string::npos || t2 == std::string::npos) continue;
        const int mode = std::atoi(line.substr(0, t1).c_str());
        const std::string hex = line.substr(t1 + 1, t2 - t1 - 1);
        const std::string srcid = line.substr(t2 + 1);
        uint8_t bytes[512]{};
        const size_t n = HexBytes(hex, bytes, sizeof bytes);
        const Triple triple = DecodeAll(mode, bytes, n);
        const bool agree = Same(triple.c, triple.u8) && Same(triple.c, triple.bytes);
        std::printf("%s", srcid.c_str());
        PrintApi(triple.c);
        PrintApi(triple.u8);
        PrintApi(triple.bytes);
        std::printf("\t%d\n", agree ? 1 : 0);
        std::fflush(stdout);
    }
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1 && std::strcmp(argv[1], "--single") == 0) {
        return RunSingle();
    }

    char buf[65536];
    while (std::fgets(buf, sizeof buf, stdin)) {
        std::string line(buf);
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
            line.pop_back();
        }
        if (line.empty()) continue;
        std::string fields[4];
        size_t start = 0;
        for (int i = 0; i < 4; ++i) {
            const auto t = line.find('\t', start);
            fields[i] = (t == std::string::npos)
                ? line.substr(start) : line.substr(start, t - start);
            if (t == std::string::npos) { fields[3] = fields[i]; break; }
            start = t + 1;
        }
        const int mode = std::atoi(fields[0].c_str());
        uint8_t bytes[512]{};
        const size_t n = HexBytes(fields[1], bytes, sizeof bytes);
        const int count = std::atoi(fields[3].c_str());
        size_t off = 0;
        for (int i = 0; i < count; ++i) {
            if (off >= n) {
                std::printf("%s\t%d\t0\t<EOF>\t\n", fields[2].c_str(), i);
                break;
            }
            const Triple t = DecodeAll(mode, bytes + off, n - off);
            const bool agree = Same(t.c, t.u8) && Same(t.c, t.bytes);
            std::string ops;
            if (t.c.full && t.c.count <= 3) {
                for (unsigned k = 0; k < t.c.count; ++k) {
                    if (k) ops += ",";
                    char cell[16];
                    std::snprintf(cell, sizeof cell, "%x", t.c.operands[k]);
                    ops += cell;
                }
            }
            std::printf("%s\t%d\t%u\t%x\t%s%s\n", fields[2].c_str(), i,
                t.c.length, t.c.opcode, ops.c_str(),
                agree ? "" : "\tAPI_MISMATCH");
            if (!t.c.valid) break;
            off += t.c.length;
        }
        std::fflush(stdout);
    }
    return 0;
}
