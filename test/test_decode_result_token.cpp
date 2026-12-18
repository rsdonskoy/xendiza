#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <type_traits>

#include <xendiza/detail/xendiza_common.hpp>
#include <xendiza/xendiza.hpp>
#include <xendiza/xendiza_c.h>

namespace xendiza {
namespace {

// Hand-computed words independent of the generated tables and accessors.
constexpr uint64_t kWordNop = 0x0000000001ad6f01ull;
constexpr uint64_t kWordVzeroUpper = 0x0000000000000a03ull;
constexpr uint64_t kWordImulTwo = 0x4000000f00f96f02ull;
constexpr uint64_t kWordImulThree = 0xc2303c0c00f96903ull;
constexpr uint64_t kWordMaximumFields = 0xffffffffffffff0full;

static_assert(sizeof(DecodedInstruction) == 8);
static_assert(sizeof(xendiza_decoded_instruction_t) == 8);
static_assert(std::is_trivially_copyable_v<DecodedInstruction>);
static_assert(std::is_standard_layout_v<DecodedInstruction>);
static_assert(DecodedInstruction{}.value == 0);
static_assert(kDecodedLengthShift == 0 && kDecodedIsaShift == 8);
static_assert(kDecodedOpcodeShift == 16 && kDecodedOperandShift == 32);
static_assert(kDecodedOperandCountShift == 62);
static_assert(kMaxOperands == 3);
static_assert(DecodedInstruction{0x0000000000000011ull}.valid());
static_assert(DecodedInstruction{0x0000000000000011ull}.opcode() == InstructionId::NONE);
static_assert(DecodedInstruction{0x4000000f00f96f02ull}.operand(0)
    == Operand::GPR16_32_64_MODRM_RM_32);

TEST(DecodeResultToken, GoldenWordsAreIndependentOfAccessors)
{
    EXPECT_EQ(DecodedInstruction{kWordNop}.length(), 1);
    EXPECT_EQ(DecodedInstruction{kWordNop}.valid(), true);
    EXPECT_EQ(DecodedInstruction{kWordNop}.error(), ErrorCode::OK);
    EXPECT_EQ(DecodedInstruction{kWordNop}.isa(), IsaId::I86);
    EXPECT_EQ(DecodedInstruction{kWordNop}.opcode(), InstructionId::NOP);
    EXPECT_EQ(DecodedInstruction{kWordNop}.instruction_id(), uint64_t{0x1adull});
    EXPECT_EQ(DecodedInstruction{kWordNop}.operand_count(), 0);
    EXPECT_EQ(DecodedInstruction{kWordNop}.operand(0), Operand::INVALID);

    // VZEROUPPER is a compact family reported at ISA-only granularity.
    const DecodedInstruction vzero{kWordVzeroUpper};
    EXPECT_TRUE(vzero.valid());
    EXPECT_FALSE(vzero.is_full());
    EXPECT_TRUE(vzero.is_isa_only());
    EXPECT_EQ(vzero.error(), ErrorCode::OK);
    EXPECT_EQ(vzero.length(), 3);
    EXPECT_EQ(vzero.isa(), IsaId::AVX);
    EXPECT_EQ(vzero.opcode(), InstructionId::NONE);
    EXPECT_EQ(vzero.instruction_id(), 0);
    EXPECT_EQ(vzero.operand_count(), 0);
    EXPECT_EQ(vzero.operand(0), Operand::INVALID);

    // Two IMUL forms share the mnemonic code but have distinct identities.
    const DecodedInstruction two{kWordImulTwo};
    const DecodedInstruction three{kWordImulThree};
    EXPECT_EQ(two.length(), 2);
    EXPECT_EQ(two.isa(), IsaId::I86);
    EXPECT_EQ(two.opcode(), InstructionId::IMUL);
    EXPECT_EQ(two.operand_count(), 1);
    EXPECT_EQ(two.operand(0), Operand::GPR16_32_64_MODRM_RM_32);
    EXPECT_EQ(two.operand(1), Operand::INVALID);
    EXPECT_EQ(three.length(), 3);
    EXPECT_EQ(three.isa(), IsaId::I186);
    EXPECT_EQ(three.opcode(), InstructionId::IMUL);
    EXPECT_EQ(three.operand_count(), 3);
    EXPECT_EQ(three.operand(0), Operand::GPR16_32_64_MODRM_REG_32);
    EXPECT_EQ(three.operand(1), Operand::GPR16_32_64_MODRM_RM_32);
    EXPECT_EQ(three.operand(2), Operand::IMM_SIMM8_8);
    EXPECT_EQ(two.opcode(), three.opcode());
    EXPECT_EQ(two.instruction_id(), uint64_t{kWordImulTwo} >> 16);
    EXPECT_EQ(three.instruction_id(), uint64_t{kWordImulThree} >> 16);
    EXPECT_NE(two.instruction_id(), three.instruction_id());
}

TEST(DecodeResultToken, MaximumFieldsAndLargeIndices)
{
    const DecodedInstruction maximum{kWordMaximumFields};
    EXPECT_TRUE(maximum.valid());
    EXPECT_TRUE(maximum.is_full());
    EXPECT_FALSE(maximum.is_isa_only());
    EXPECT_EQ(maximum.length(), 15);
    EXPECT_EQ(maximum.isa(), static_cast<IsaId>(0xff));
    EXPECT_EQ(maximum.opcode(), static_cast<InstructionId>(0xffff));
    EXPECT_EQ(maximum.instruction_id(), uint64_t{0xffffffffffffull});
    EXPECT_EQ(maximum.operand_count(), 3);
    EXPECT_EQ(maximum.operand(0), static_cast<Operand>(0x3ff));
    EXPECT_EQ(maximum.operand(1), static_cast<Operand>(0x3ff));
    EXPECT_EQ(maximum.operand(2), static_cast<Operand>(0x3ff));
    EXPECT_EQ(maximum.operand(3), Operand::INVALID);
    EXPECT_EQ(maximum.operand(256), Operand::INVALID);
    EXPECT_EQ(maximum.operand(static_cast<std::size_t>(-1)), Operand::INVALID);

    constexpr uint64_t kInactivePayloads =
        (uint64_t{1} << 32) | (uint64_t{2} << 42) | (uint64_t{3} << 52)
        | (uint64_t{0x1ad} << 16);
    const DecodedInstruction one = DecodedInstruction{kInactivePayloads | 1};
    EXPECT_EQ(one.operand_count(), 0);
    EXPECT_EQ(one.operand(0), Operand::INVALID);
    EXPECT_EQ(one.operand(1), Operand::INVALID);
    EXPECT_EQ(one.operand(2), Operand::INVALID);
    constexpr uint64_t kOneActiveWithEmptyFirst =
        (uint64_t{2} << 42) | (uint64_t{3} << 52) | (uint64_t{0x1ad} << 16);
    const DecodedInstruction two =
        DecodedInstruction{kOneActiveWithEmptyFirst | (uint64_t{1} << 62) | 1};
    EXPECT_EQ(two.operand_count(), 1);
    EXPECT_EQ(two.operand(0), Operand::INVALID); // raw id zero stays inactive
    EXPECT_EQ(two.operand(1), Operand::INVALID);
    EXPECT_EQ(two.operand(2), Operand::INVALID);
}

TEST(DecodeResultToken, InvalidFieldsAndErrors)
{
    const DecodedInstruction zero;
    EXPECT_EQ(zero.value, 0);
    EXPECT_FALSE(zero.valid());
    EXPECT_FALSE(zero.is_full());
    EXPECT_FALSE(zero.is_isa_only());
    EXPECT_EQ(zero.length(), 0);
    EXPECT_EQ(zero.error(), ErrorCode::UNKNOWN_ERROR);
    EXPECT_EQ(zero.isa(), IsaId::NONE);
    EXPECT_EQ(zero.opcode(), InstructionId::NONE);
    EXPECT_EQ(zero.instruction_id(), 0);
    EXPECT_EQ(zero.operand_count(), 0);
    EXPECT_EQ(zero.operand(0), Operand::INVALID);

    const DecodedInstruction insufficient{0xe100ull};
    const DecodedInstruction undefined{0xe200ull};
    EXPECT_FALSE(insufficient.valid());
    EXPECT_EQ(insufficient.error(), ErrorCode::INSUFFICIENT_BUFFER);
    EXPECT_EQ(insufficient.length(), 0);
    EXPECT_EQ(insufficient.opcode(), InstructionId::NONE);
    EXPECT_EQ(insufficient.operand(0), Operand::INVALID);
    EXPECT_EQ(undefined.error(), ErrorCode::UNDEFINED_INSTRUCTION);
    EXPECT_EQ(undefined.instruction_id(), 0);

    // A zero code is ISA-only, regardless of stale payload bits.
    const uint64_t raw_isa_only =
        (uint64_t{0x3} << 62) | (uint64_t{1} << 16)
        | (uint64_t{3} << 8) | 2;
    const DecodedInstruction compact{raw_isa_only & ~(uint64_t{0xffff} << 16)};
    EXPECT_TRUE(compact.valid());
    EXPECT_TRUE(compact.is_isa_only());
    EXPECT_FALSE(compact.is_full());
    EXPECT_EQ(compact.opcode(), InstructionId::NONE);
    EXPECT_EQ(compact.instruction_id(), 0);
    EXPECT_EQ(compact.operand_count(), 0);
    EXPECT_EQ(compact.operand(0), Operand::INVALID);
}

TEST(DecodeResultToken, IdentityExcludesLengthAndIsa)
{
    const uint64_t payload = kWordImulThree & ~uint64_t{0xffff};
    const DecodedInstruction a = DecodedInstruction{payload | (uint64_t{1} << 8) | 3};
    const DecodedInstruction b = DecodedInstruction{payload | (uint64_t{196} << 8) | 15};
    EXPECT_EQ(a.instruction_id(), b.instruction_id());
    EXPECT_EQ(a.opcode(), b.opcode());
    EXPECT_EQ(a.operand_count(), b.operand_count());
    EXPECT_NE(a.length(), b.length());
    EXPECT_NE(a.isa(), b.isa());
    EXPECT_EQ(a.instruction_id(), payload >> 16);
}

TEST(DecodeResultToken, RealDecodeMatchesGoldenWords)
{
    const std::array<uint8_t, 1> nop = {0x90};
    const std::array<uint8_t, 3> vzero = {0xc5, 0xf8, 0x77};
    const std::array<uint8_t, 2> imul_two = {0xf7, 0xea};
    const std::array<uint8_t, 3> imul_three = {0x6b, 0xd2, 0x7f};
    EXPECT_EQ(Disasm<64>(gsl::span<const uint8_t>(nop)).value, kWordNop);
    EXPECT_EQ(Disasm<32>(gsl::span<const uint8_t>(nop)).value, kWordNop);
    EXPECT_EQ(Disasm<64>(gsl::span<const uint8_t>(vzero)).value, kWordVzeroUpper);
    EXPECT_EQ(Disasm<64>(gsl::span<const uint8_t>(imul_two)).value, kWordImulTwo);
    EXPECT_EQ(Disasm<64>(gsl::span<const uint8_t>(imul_three)).value, kWordImulThree);
}

} // namespace
} // namespace xendiza
