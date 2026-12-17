#include <xendiza/detail/instruction.hpp>
#include <xendiza/detail/opcode_id.hpp>
#include <xendiza/detail/xendiza_common.hpp>

namespace xendiza {

// An active slot must hold a concrete operand, never Operand::invalid.
constexpr InstructionId kInvalidActive = detail::MakeInstructionId<
    OpcodeId::NOP, Operand::invalid>();

static_assert(kInvalidActive.operand_count() == 1);

} // namespace xendiza
