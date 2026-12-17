#include <xendiza/detail/instruction.hpp>
#include <xendiza/detail/opcode_id.hpp>
#include <xendiza/detail/xendiza_common.hpp>

namespace xendiza {

// An active operand slot must hold a concrete value operand, never the
// padding sentinel Operand::noopr.
constexpr InstructionId kActiveNoopr = IID(NOP, noopr);

static_assert(kActiveNoopr.operand_count() == 1);

} // namespace xendiza
