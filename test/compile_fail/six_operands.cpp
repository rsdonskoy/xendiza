#include <xendiza/detail/instruction.hpp>
#include <xendiza/detail/opcode_id.hpp>
#include <xendiza/detail/xendiza_common.hpp>

namespace xendiza {

// Six operands exceed the five-slot identity and must be rejected at compile time.
constexpr InstructionId kTooMany = detail::MakeInstructionId<
    OpcodeId::MOVUPS,
    Operand::xmm, Operand::m128, Operand::ymm, Operand::m256, Operand::m256_vsib,
    Operand::xmm>();

static_assert(kTooMany.operand_count() == 6);

} // namespace xendiza
