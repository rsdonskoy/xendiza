// Reference decoder for the Zydis coverage audit.
// Input (stdin): id TAB mode TAB hexbytes
// Output (stdout): id TAB status TAB length TAB mnemonic TAB visible TAB total
//                  TAB category TAB isa_set TAB operands TAB modrm_offset

#include "zydis_audit_common.h"

#include <iostream>
#include <string>
#include <vector>

namespace {

using namespace xendiza_audit;

} // namespace

int main()
{
    ZydisDecoder decoder32;
    ZydisDecoder decoder64;
    if (!InitDecoder(decoder32, "32") || !InitDecoder(decoder64, "64"))
    {
        std::fprintf(stderr, "failed to initialize decoder\n");
        return 2;
    }

    std::string line;
    while (std::getline(std::cin, line))
    {
        StripLineEnd(line);
        if (line.empty()) continue;
        const std::vector<std::string> fields = SplitTabs(line);
        if (fields.size() < 3)
        {
            std::fprintf(stderr, "malformed input line: %s\n", line.c_str());
            return 2;
        }
        const std::string& id = fields[0];
        const std::string& mode = fields[1];
        const std::string& hex = fields[2];
        std::vector<std::uint8_t> bytes;
        if (!ParseHex(hex, bytes))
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
        const ZyanStatus status = ZydisDecoderDecodeFull(decoder, buffer, bytes.size(),
            &instruction, operands);
        if (ZYAN_SUCCESS(status))
        {
            const char* mnemonic = ZydisMnemonicGetString(instruction.mnemonic);
            const char* category = ZydisCategoryGetString(instruction.meta.category);
            const char* isa_set = ZydisISASetGetString(instruction.meta.isa_set);
            std::cout << id << '\t' << StatusName(status) << '\t'
                      << unsigned(instruction.length) << '\t'
                      << (mnemonic ? mnemonic : "-") << '\t'
                      << unsigned(instruction.operand_count_visible) << '\t'
                      << unsigned(instruction.operand_count) << '\t'
                      << (category ? category : "-") << '\t'
                      << (isa_set ? isa_set : "-") << '\t'
                      << VisibleOperands(instruction, operands, machine_mode) << '\t'
                      << unsigned(instruction.raw.modrm.offset) << '\n';
        }
        else
        {
            std::cout << id << '\t' << StatusName(status) << "\t0\t-\t0\t0\t-\t-\t\t0\n";
        }
    }
    return 0;
}
