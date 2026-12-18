#include <gtest/gtest.h>

#include <cstdint>
#include <type_traits>

#include <xendiza/detail/xendiza_common.hpp>
#include <xendiza/xendiza_c.h>
#include <xendiza/xendiza_ids.hpp>

namespace {

static_assert(sizeof(xendiza::InstructionId) == 2);
static_assert(sizeof(xendiza::Operand) == 2);
static_assert(sizeof(xendiza::IsaId) == 1);
static_assert(std::is_same_v<std::underlying_type_t<xendiza::InstructionId>, uint16_t>);
static_assert(std::is_same_v<std::underlying_type_t<xendiza::Operand>, uint16_t>);
static_assert(std::is_same_v<std::underlying_type_t<xendiza::IsaId>, uint8_t>);
static_assert(std::is_same_v<std::underlying_type_t<xendiza::ErrorCode>, uint8_t>);

static_assert(sizeof(xendiza::DecodedInstruction) == 8);
static_assert(alignof(xendiza::DecodedInstruction) == alignof(uint64_t));
static_assert(sizeof(xendiza_decoded_instruction_t) == 8);
static_assert(std::is_standard_layout_v<xendiza::DecodedInstruction>);
static_assert(std::is_standard_layout_v<xendiza_decoded_instruction_t>);

static_assert(xendiza::kDecodedLengthShift == XENDIZA_DECODED_LENGTH_SHIFT);
static_assert(xendiza::kDecodedIsaShift == XENDIZA_DECODED_ISA_SHIFT);
static_assert(xendiza::kDecodedOpcodeShift == XENDIZA_DECODED_OPCODE_SHIFT);
static_assert(xendiza::kDecodedOperandShift == XENDIZA_DECODED_OPERAND_SHIFT);
static_assert(xendiza::kDecodedOperandCountShift == XENDIZA_DECODED_OPERAND_COUNT_SHIFT);
static_assert(xendiza::kDecodedLengthMask == XENDIZA_DECODED_LENGTH_MASK);
static_assert(xendiza::kDecodedIsaMask == XENDIZA_DECODED_ISA_MASK);
static_assert(xendiza::kDecodedOpcodeMask == XENDIZA_DECODED_OPCODE_MASK);
static_assert(xendiza::kDecodedOperandMask == XENDIZA_DECODED_OPERAND_MASK);
static_assert(xendiza::kDecodedOperandCountMask == XENDIZA_DECODED_OPERAND_COUNT_MASK);
static_assert(xendiza::kMaxOperands == XENDIZA_MAX_OPERANDS);

static_assert(static_cast<uint16_t>(xendiza::InstructionId::NONE) == XENDIZA_INSTRUCTION_NONE);
static_assert(static_cast<uint16_t>(xendiza::InstructionId::NOP) == XENDIZA_INSTRUCTION_NOP);
static_assert(static_cast<uint16_t>(xendiza::InstructionId::VZEROUPPER) == XENDIZA_INSTRUCTION_VZEROUPPER);
static_assert(static_cast<uint16_t>(xendiza::InstructionId::IMUL) == XENDIZA_INSTRUCTION_IMUL);
static_assert(static_cast<uint16_t>(xendiza::Operand::INVALID) == XENDIZA_OPERAND_INVALID);
static_assert(static_cast<uint16_t>(xendiza::Operand::IMM_NONE_8) == XENDIZA_OPERAND_IMM_NONE_8);
static_assert(static_cast<uint16_t>(xendiza::IsaId::NONE) == XENDIZA_ISA_NONE);
static_assert(static_cast<uint16_t>(xendiza::IsaId::I86) == XENDIZA_ISA_I86);
static_assert(static_cast<uint16_t>(xendiza::IsaId::AVX) == XENDIZA_ISA_AVX);

static_assert(xendiza::InstructionId::CMOVNB == xendiza::InstructionId::CMOVAE);
static_assert(xendiza::InstructionId::CMOVNBE == xendiza::InstructionId::CMOVA);
static_assert(XENDIZA_INSTRUCTION_CMOVNB == XENDIZA_INSTRUCTION_CMOVAE);
static_assert(XENDIZA_INSTRUCTION_CMOVNBE == XENDIZA_INSTRUCTION_CMOVA);
static_assert(static_cast<uint16_t>(xendiza::InstructionId::CMOVNB)
    == XENDIZA_INSTRUCTION_CMOVNB);

} // namespace

TEST(AbiBaseline, GeneratedIdentifiersMatchBetweenLanguages)
{
    EXPECT_EQ(static_cast<uint16_t>(xendiza::InstructionId::NONE), 0u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::InstructionId::NOP), 429u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::InstructionId::VZEROUPPER), 1116u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::InstructionId::IMUL), 249u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::InstructionId::ADD), 7u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::InstructionId::UD2), 1401u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::InstructionId::UD2),
        XENDIZA_INSTRUCTION_UD2);

    EXPECT_EQ(static_cast<uint16_t>(xendiza::Operand::INVALID), 65535u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::Operand::GPR16_32_64_MODRM_REG_32), 12u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::Operand::GPR16_32_64_MODRM_RM_32), 15u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::Operand::IMM_SIMM8_8), 35u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::Operand::SREG_NONE_16), 55u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::Operand::SREG_NONE_16),
        XENDIZA_OPERAND_SREG_NONE_16);

    EXPECT_EQ(static_cast<uint16_t>(xendiza::IsaId::NONE), 0u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::IsaId::I86), 111u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::IsaId::I186), 105u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::IsaId::AVX), 10u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::IsaId::AVX512F_512), 32u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::IsaId::XSAVES), 196u);
    EXPECT_EQ(static_cast<uint16_t>(xendiza::IsaId::XSAVES), XENDIZA_ISA_XSAVES);
}

TEST(AbiBaseline, DecodedWordLayoutAndErrorCodesAreStable)
{
    EXPECT_EQ(sizeof(xendiza::DecodedInstruction), 8u);
    EXPECT_EQ(sizeof(xendiza_decoded_instruction_t), 8u);
    EXPECT_EQ(xendiza::kDecodedLengthShift, 0u);
    EXPECT_EQ(xendiza::kDecodedIsaShift, 8u);
    EXPECT_EQ(xendiza::kDecodedOpcodeShift, 16u);
    EXPECT_EQ(xendiza::kDecodedOperandShift, 32u);
    EXPECT_EQ(xendiza::kDecodedOperandCountShift, 62u);
    EXPECT_EQ(xendiza::kMaxOperands, 3u);
    EXPECT_EQ(static_cast<uint8_t>(xendiza::ErrorCode::OK), XENDIZA_ERROR_OK);
    EXPECT_EQ(static_cast<uint8_t>(xendiza::ErrorCode::UNKNOWN_ERROR), XENDIZA_ERROR_UNKNOWN);
    EXPECT_EQ(static_cast<uint8_t>(xendiza::ErrorCode::INSUFFICIENT_BUFFER),
        XENDIZA_ERROR_INSUFFICIENT_BUFFER);
    EXPECT_EQ(static_cast<uint8_t>(xendiza::ErrorCode::UNDEFINED_INSTRUCTION),
        XENDIZA_ERROR_UNDEFINED_INSTRUCTION);
}
