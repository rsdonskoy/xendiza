#include <xendiza/detail/instruction.hpp>
#include <xendiza/detail/opcode_id.hpp>
#include <xendiza/detail/xendiza_common.hpp>

namespace xendiza {

// INVALID_OPCODE is a dispatch placeholder and must never become a successful
// instruction identity.
constexpr InstructionId kInvalidOpcode = IID(INVALID_OPCODE);

static_assert(kInvalidOpcode.operand_count() == 0);

} // namespace xendiza
