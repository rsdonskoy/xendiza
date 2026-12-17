#include <xendiza/detail/instruction.hpp>
#include <xendiza/detail/opcode_id.hpp>
#include <xendiza/detail/xendiza_common.hpp>

namespace xendiza {

// An opcode above the 12-bit field must not be silently truncated.
constexpr InstructionId kOversizedOpcode = detail::MakeInstructionId<
    static_cast<OpcodeId>(0x1000), Operand::xmm>();

static_assert(kOversizedOpcode.opcode() == static_cast<OpcodeId>(0x1000));

} // namespace xendiza
