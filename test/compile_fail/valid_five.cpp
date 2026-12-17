#include <xendiza/detail/instruction.hpp>
#include <xendiza/detail/opcode_id.hpp>
#include <xendiza/detail/xendiza_common.hpp>

namespace xendiza {

// Positive control: five operands are accepted and keep declaration order.
constexpr InstructionId kValidFive = detail::MakeInstructionId<
    OpcodeId::MOVUPS,
    Operand::xmm, Operand::m128, Operand::ymm, Operand::m256, Operand::m256_vsib>();

static_assert(kValidFive.operand_count() == 5);
static_assert(kValidFive.operand(0) == Operand::xmm);
static_assert(kValidFive.operand(4) == Operand::m256_vsib);

} // namespace xendiza
