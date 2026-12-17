// Private traced reference decoder for witness verification.
// Input (stdin): id TAB mode TAB hexbytes
// Output (stdout): id TAB status TAB length TAB encoding TAB definition_id
//                  TAB trace_count TAB mnemonic TAB visible TAB total
//                  TAB category TAB isa_set TAB operands

#include "zydis_audit_common.h"

#include <iostream>
#include <string>
#include <vector>

extern "C" {
void ZydisAuditTraceReset(void);
void ZydisAuditTraceGet(int* encoding, ZyanU16* id, ZyanU32* count);
ZyanU32 ZydisAuditTraceFallbackCount(void);
}

int main()
{
    ZydisDecoder decoder32;
    ZydisDecoder decoder64;
    if (!xendiza_audit::InitDecoder(decoder32, "32") ||
        !xendiza_audit::InitDecoder(decoder64, "64"))
    {
        std::fprintf(stderr, "failed to initialize decoder\n");
        return 2;
    }

    std::string line;
    while (std::getline(std::cin, line))
    {
        xendiza_audit::StripLineEnd(line);
        if (line.empty()) continue;
        const std::vector<std::string> fields = xendiza_audit::SplitTabs(line);
        if (fields.size() < 3)
        {
            std::fprintf(stderr, "malformed input line: %s\n", line.c_str());
            return 2;
        }
        const std::string& id = fields[0];
        const std::string& mode = fields[1];
        const std::string& hex = fields[2];
        std::vector<std::uint8_t> bytes;
        if (!xendiza_audit::ParseHex(hex, bytes))
        {
            std::fprintf(stderr, "malformed hex for id %s\n", id.c_str());
            return 2;
        }
        const ZydisDecoder* decoder = nullptr;
        ZydisMachineMode machine_mode = ZYDIS_MACHINE_MODE_LEGACY_32;
        if (mode == "32" || mode == "legacy-32")
        {
            decoder = &decoder32;
            machine_mode = ZYDIS_MACHINE_MODE_LEGACY_32;
        }
        else if (mode == "64" || mode == "long-64")
        {
            decoder = &decoder64;
            machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
        }
        else
        {
            std::fprintf(stderr, "unknown mode %s for id %s\n", mode.c_str(), id.c_str());
            return 2;
        }

        ZydisDecodedInstruction instruction{};
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
        std::uint8_t dummy = 0;
        const void* buffer = bytes.empty() ? static_cast<const void*>(&dummy)
            : static_cast<const void*>(bytes.data());
        ZydisAuditTraceReset();
        const ZyanStatus status = ZydisDecoderDecodeFull(decoder, buffer, bytes.size(),
            &instruction, operands);
        int encoding = -1;
        ZyanU16 definition_id = 0;
        ZyanU32 trace_count = 0;
        ZydisAuditTraceGet(&encoding, &definition_id, &trace_count);

        if (ZYAN_SUCCESS(status))
        {
            const char* mnemonic = ZydisMnemonicGetString(instruction.mnemonic);
            const char* category = ZydisCategoryGetString(instruction.meta.category);
            const char* isa_set = ZydisISASetGetString(instruction.meta.isa_set);
            std::cout << id << '\t' << xendiza_audit::StatusName(status) << '\t'
                      << unsigned(instruction.length) << '\t'
                      << (encoding >= 0
                            ? xendiza_audit::EncodingName(
                                static_cast<ZydisInstructionEncoding>(encoding))
                            : "-") << '\t'
                      << unsigned(definition_id) << '\t'
                      << unsigned(trace_count) << '\t'
                      << unsigned(ZydisAuditTraceFallbackCount()) << '\t'
                      << (mnemonic ? mnemonic : "-") << '\t'
                      << unsigned(instruction.operand_count_visible) << '\t'
                      << unsigned(instruction.operand_count) << '\t'
                      << (category ? category : "-") << '\t'
                      << (isa_set ? isa_set : "-") << '\t'
                      << xendiza_audit::VisibleOperands(instruction, operands, machine_mode)
                      << '\n';
        }
        else
        {
            std::cout << id << '\t' << xendiza_audit::StatusName(status)
                      << "\t0\t-\t0\t" << unsigned(trace_count)
                      << '\t' << unsigned(ZydisAuditTraceFallbackCount())
                      << "\t-\t0\t0\t-\t-\t\n";
        }
    }
    return 0;
}
