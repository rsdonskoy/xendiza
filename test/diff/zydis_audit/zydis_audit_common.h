#ifndef XENDIZA_TEST_DIFF_ZYDIS_AUDIT_COMMON_H
#define XENDIZA_TEST_DIFF_ZYDIS_AUDIT_COMMON_H

#include <Zydis/Zydis.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace xendiza_audit {

inline const char* StatusName(ZyanStatus status)
{
    if (ZYAN_SUCCESS(status)) return "OK";
    if (status == ZYDIS_STATUS_NO_MORE_DATA) return "NO_MORE_DATA";
    if (status == ZYDIS_STATUS_DECODING_ERROR) return "DECODING_ERROR";
    if (status == ZYDIS_STATUS_INSTRUCTION_TOO_LONG) return "INSTRUCTION_TOO_LONG";
    if (status == ZYDIS_STATUS_BAD_REGISTER) return "BAD_REGISTER";
    if (status == ZYDIS_STATUS_ILLEGAL_LOCK) return "ILLEGAL_LOCK";
    if (status == ZYDIS_STATUS_ILLEGAL_LEGACY_PFX) return "ILLEGAL_LEGACY_PFX";
    if (status == ZYDIS_STATUS_ILLEGAL_REX) return "ILLEGAL_REX";
    if (status == ZYDIS_STATUS_INVALID_MAP) return "INVALID_MAP";
    if (status == ZYDIS_STATUS_MALFORMED_EVEX) return "MALFORMED_EVEX";
    if (status == ZYDIS_STATUS_MALFORMED_MVEX) return "MALFORMED_MVEX";
    if (status == ZYDIS_STATUS_INVALID_MASK) return "INVALID_MASK";
    if (status == ZYDIS_STATUS_SKIP_TOKEN) return "SKIP_TOKEN";
    if (status == ZYDIS_STATUS_IMPOSSIBLE_INSTRUCTION) return "IMPOSSIBLE_INSTRUCTION";
    return "ERROR";
}

inline const char* EncodingName(ZydisInstructionEncoding encoding)
{
    switch (encoding)
    {
    case ZYDIS_INSTRUCTION_ENCODING_LEGACY: return "LEGACY";
    case ZYDIS_INSTRUCTION_ENCODING_3DNOW: return "3DNOW";
    case ZYDIS_INSTRUCTION_ENCODING_XOP: return "XOP";
    case ZYDIS_INSTRUCTION_ENCODING_VEX: return "VEX";
    case ZYDIS_INSTRUCTION_ENCODING_EVEX: return "EVEX";
    case ZYDIS_INSTRUCTION_ENCODING_MVEX: return "MVEX";
    default: return "INVALID";
    }
}

inline const char* RegisterClassName(ZydisRegisterClass regclass)
{
    switch (regclass)
    {
    case ZYDIS_REGCLASS_GPR8: return "GPR8";
    case ZYDIS_REGCLASS_GPR16: return "GPR16";
    case ZYDIS_REGCLASS_GPR32: return "GPR32";
    case ZYDIS_REGCLASS_GPR64: return "GPR64";
    case ZYDIS_REGCLASS_X87: return "X87";
    case ZYDIS_REGCLASS_MMX: return "MMX";
    case ZYDIS_REGCLASS_XMM: return "XMM";
    case ZYDIS_REGCLASS_YMM: return "YMM";
    case ZYDIS_REGCLASS_ZMM: return "ZMM";
    case ZYDIS_REGCLASS_TMM: return "TMM";
    case ZYDIS_REGCLASS_FLAGS: return "FLAGS";
    case ZYDIS_REGCLASS_IP: return "IP";
    case ZYDIS_REGCLASS_SEGMENT: return "SEGMENT";
    case ZYDIS_REGCLASS_TABLE: return "TABLE";
    case ZYDIS_REGCLASS_TEST: return "TEST";
    case ZYDIS_REGCLASS_CONTROL: return "CONTROL";
    case ZYDIS_REGCLASS_DEBUG: return "DEBUG";
    case ZYDIS_REGCLASS_MASK: return "MASK";
    case ZYDIS_REGCLASS_BOUND: return "BOUND";
    default: return "INVALID";
    }
}

inline const char* MemoryTypeName(ZydisMemoryOperandType type)
{
    switch (type)
    {
    case ZYDIS_MEMOP_TYPE_MEM: return "MEM";
    case ZYDIS_MEMOP_TYPE_AGEN: return "AGEN";
    case ZYDIS_MEMOP_TYPE_MIB: return "MIB";
    case ZYDIS_MEMOP_TYPE_VSIB: return "VSIB";
    default: return "INVALID";
    }
}

inline std::string OperandToken(const ZydisDecodedOperand& operand,
    ZydisMachineMode machine_mode)
{
    switch (operand.type)
    {
    case ZYDIS_OPERAND_TYPE_REGISTER:
    {
        const char* regclass = RegisterClassName(
            ZydisRegisterGetClass(operand.reg.value));
        char buffer[64];
        std::snprintf(buffer, sizeof buffer, "reg:%s:%u:%s", regclass,
            unsigned(operand.size), ZydisRegisterGetString(operand.reg.value));
        (void)machine_mode;
        return buffer;
    }
    case ZYDIS_OPERAND_TYPE_MEMORY:
    {
        char buffer[64];
        std::snprintf(buffer, sizeof buffer, "mem:%s:%u", MemoryTypeName(operand.mem.type),
            unsigned(operand.size));
        return buffer;
    }
    case ZYDIS_OPERAND_TYPE_POINTER:
    {
        char buffer[64];
        std::snprintf(buffer, sizeof buffer, "ptr:%u", unsigned(operand.size));
        return buffer;
    }
    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
    {
        char buffer[64];
        std::snprintf(buffer, sizeof buffer, "imm:%u:%s", unsigned(operand.size),
            operand.imm.is_relative ? "rel" : "abs");
        return buffer;
    }
    default:
        return "?";
    }
}

inline std::string VisibleOperands(const ZydisDecodedInstruction& instruction,
    const ZydisDecodedOperand* operands, ZydisMachineMode machine_mode)
{
    std::string result;
    const ZyanU8 count = instruction.operand_count_visible < ZYDIS_MAX_OPERAND_COUNT
        ? instruction.operand_count_visible : ZYDIS_MAX_OPERAND_COUNT;
    for (ZyanU8 i = 0; i < count; ++i)
    {
        if (i) result.push_back(',');
        result += OperandToken(operands[i], machine_mode);
    }
    return result;
}

inline bool ParseHex(const std::string& hex, std::vector<std::uint8_t>& bytes)
{
    bytes.clear();
    if (hex.size() % 2 != 0)
        return false;
    auto hex_value = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < hex.size(); i += 2)
    {
        const int hi = hex_value(hex[i]);
        const int lo = hex_value(hex[i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        bytes.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return true;
}

inline std::vector<std::string> SplitTabs(const std::string& line)
{
    std::vector<std::string> fields;
    std::size_t start = 0;
    while (true)
    {
        const std::size_t tab = line.find('\t', start);
        if (tab == std::string::npos)
        {
            fields.push_back(line.substr(start));
            break;
        }
        fields.push_back(line.substr(start, tab - start));
        start = tab + 1;
    }
    return fields;
}

inline void StripLineEnd(std::string& line)
{
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r'))
        line.pop_back();
}

inline bool InitDecoder(ZydisDecoder& decoder, const char* mode)
{
    if (std::string(mode) == "32" || std::string(mode) == "legacy-32")
        return ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32,
            ZYDIS_STACK_WIDTH_32));
    if (std::string(mode) == "64" || std::string(mode) == "long-64")
        return ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64,
            ZYDIS_STACK_WIDTH_64));
    return false;
}

} // namespace xendiza_audit

#endif
