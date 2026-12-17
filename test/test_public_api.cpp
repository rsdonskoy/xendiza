#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <gsl/span>

#include <xendiza/xendiza_c.h>
#include <xendiza/xendiza.hpp>

TEST(PublicApiTest, Disasm64_Uint8Span)
{
    std::array<uint8_t, 2> code { 0x90, 0x90 }; // NOP

    const auto result = xendiza::Disasm<64>(gsl::span<const uint8_t>(code));

    EXPECT_EQ(result.opcode(), xendiza::OpcodeId::NOP);
    EXPECT_EQ(result.length(), 1);
}

TEST(PublicApiTest, Disasm64_ByteSpan)
{
    std::array<std::byte, 2> code { std::byte{0x90}, std::byte{0x90} }; // NOP

    const auto result = xendiza::Disasm<64>(gsl::span<const std::byte>(code));

    EXPECT_EQ(result.opcode(), xendiza::OpcodeId::NOP);
    EXPECT_EQ(result.length(), 1);
}

TEST(PublicApiTest, CAbi_Disasm64_Parity)
{
    std::array<uint8_t, 2> code { 0x90, 0x90 }; // NOP

    const auto cpp_result = xendiza::Disasm<64>(gsl::span<const uint8_t>(code));
    const auto c_result = xendiza_disasm64(code.data(), code.size());

    EXPECT_EQ(xendiza_decoded_instruction_length(c_result), cpp_result.length());
    EXPECT_EQ(xendiza_decoded_instruction_opcode(c_result), static_cast<uint16_t>(cpp_result.opcode()));
    EXPECT_EQ(xendiza_decoded_instruction_operand_count(c_result), cpp_result.operand_count());
    EXPECT_EQ(xendiza_decoded_instruction_operand(c_result, 0), static_cast<uint16_t>(cpp_result.operand(0)));
}

TEST(PublicApiTest, Disasm32_Uint8Span)
{
    std::array<uint8_t, 2> code { 0x90, 0x90 }; // NOP

    const auto result = xendiza::Disasm<32>(gsl::span<const uint8_t>(code));

    EXPECT_EQ(result.opcode(), xendiza::OpcodeId::NOP);
    EXPECT_EQ(result.length(), 1);
}

TEST(PublicApiTest, Disasm32_ByteSpan)
{
    std::array<std::byte, 2> code { std::byte{0x90}, std::byte{0x90} }; // NOP

    const auto result = xendiza::Disasm<32>(gsl::span<const std::byte>(code));

    EXPECT_EQ(result.opcode(), xendiza::OpcodeId::NOP);
    EXPECT_EQ(result.length(), 1);
}

TEST(PublicApiTest, CAbi_Disasm32_Parity)
{
    std::array<uint8_t, 2> code { 0x90, 0x90 }; // NOP

    const auto cpp_result = xendiza::Disasm<32>(gsl::span<const uint8_t>(code));
    const auto c_result = xendiza_disasm32(code.data(), code.size());

    EXPECT_EQ(xendiza_decoded_instruction_length(c_result), cpp_result.length());
    EXPECT_EQ(xendiza_decoded_instruction_opcode(c_result), static_cast<uint16_t>(cpp_result.opcode()));
    EXPECT_EQ(xendiza_decoded_instruction_operand_count(c_result), cpp_result.operand_count());
    EXPECT_EQ(xendiza_decoded_instruction_operand(c_result, 0), static_cast<uint16_t>(cpp_result.operand(0)));
}

