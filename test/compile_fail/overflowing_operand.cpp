#include <xendiza/detail/instruction.hpp>
#include <xendiza/detail/opcode_id.hpp>
#include <xendiza/detail/xendiza_common.hpp>

namespace xendiza {

// Raw operand 511 is the internal invalid marker; it is not a 9-bit operand.
constexpr InstructionId kOverflowingOperand = detail::MakeInstructionId<
    OpcodeId::NOP, static_cast<Operand>(511)>();

static_assert(kOverflowingOperand.operand_count() == 1);

} // namespace xendiza
