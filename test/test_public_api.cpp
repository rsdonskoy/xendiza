#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <xendiza/xendiza.hpp>
#if !defined(IN) || !defined(OUT)
#error "Xendiza must preserve the Windows SDK annotations"
#endif
#endif

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <gsl/span>
#include <utility>
#include <vector>

#include <xendiza/xendiza_c.h>
#include <xendiza/xendiza.hpp>

namespace {

static_assert(static_cast<uint16_t>(xendiza::InstructionId::IN_) == XENDIZA_INSTRUCTION_IN);
static_assert(static_cast<uint16_t>(xendiza::InstructionId::OUT_) == XENDIZA_INSTRUCTION_OUT);

struct PublicWords {
    uint64_t c = 0;
    uint64_t cpp_uint8 = 0;
    uint64_t cpp_byte = 0;
};

PublicWords decode_public(const uint8_t* bytes, std::size_t size, int mode)
{
    PublicWords words;
    const auto bytes_span = gsl::span<const uint8_t>(bytes, size);
    std::vector<std::byte> raw;
    raw.reserve(size);
    for (std::size_t i = 0; i < size; ++i) {
        raw.push_back(static_cast<std::byte>(bytes[i]));
    }
    const auto byte_span = gsl::span<const std::byte>(raw);
    if (mode == 32) {
        words.c = xendiza_disasm32(bytes, size).value;
        words.cpp_uint8 = xendiza::Disasm<32>(bytes_span).value;
        words.cpp_byte = xendiza::Disasm<32>(byte_span).value;
    } else {
        words.c = xendiza_disasm64(bytes, size).value;
        words.cpp_uint8 = xendiza::Disasm<64>(bytes_span).value;
        words.cpp_byte = xendiza::Disasm<64>(byte_span).value;
    }
    return words;
}

void expect_fields_agree(uint64_t word)
{
    const xendiza_decoded_instruction_t c{word};
    const xendiza::DecodedInstruction cpp{word};
    EXPECT_EQ(word, cpp.value);
    EXPECT_EQ(xendiza_decoded_instruction_length(c), cpp.length());
    EXPECT_EQ(xendiza_decoded_instruction_valid(c) != 0, cpp.valid());
    EXPECT_EQ(xendiza_decoded_instruction_is_full(c) != 0, cpp.is_full());
    EXPECT_EQ(xendiza_decoded_instruction_is_isa_only(c) != 0, cpp.is_isa_only());
    EXPECT_EQ(xendiza_decoded_instruction_isa(c), static_cast<xendiza_isa_id_t>(cpp.isa()));
    EXPECT_EQ(xendiza_decoded_instruction_opcode(c),
        static_cast<xendiza_instruction_id_t>(cpp.opcode()));
    EXPECT_EQ(xendiza_decoded_instruction_id(c), cpp.instruction_id());
    EXPECT_EQ(xendiza_decoded_instruction_operand_count(c), cpp.operand_count());
    for (std::size_t i = 0; i < 5; ++i) {
        EXPECT_EQ(xendiza_decoded_instruction_operand(c, i),
            static_cast<xendiza_operand_id_t>(cpp.operand(i)));
    }
    if (cpp.valid()) {
        EXPECT_EQ(xendiza_decoded_instruction_error(c), XENDIZA_ERROR_OK);
        EXPECT_EQ(cpp.error(), xendiza::ErrorCode::OK);
        EXPECT_EQ(cpp.length(), static_cast<uint8_t>(word & 0xffu));
    } else {
        EXPECT_EQ(xendiza_decoded_instruction_error(c),
            static_cast<uint8_t>(cpp.error()));
    }
}

void expect_public_equivalence(const uint8_t* bytes, std::size_t size, int mode)
{
    const auto words = decode_public(bytes, size, mode);
    EXPECT_EQ(words.c, words.cpp_uint8);
    EXPECT_EQ(words.cpp_uint8, words.cpp_byte);
    expect_fields_agree(words.c);
}

} // namespace

TEST(PublicApiTest, EntryPointsAgreeForBothModes)
{
    const std::array<std::uint8_t, 8> stream = {
        0x90, 0x0f, 0x58, 0xc1, 0xc5, 0xf8, 0x77, 0x90};
    for (int mode : {32, 64}) {
        for (std::size_t offset = 0; offset < stream.size();) {
            const auto words = decode_public(stream.data() + offset,
                stream.size() - offset, mode);
            EXPECT_EQ(words.c, words.cpp_uint8);
            EXPECT_EQ(words.cpp_uint8, words.cpp_byte);
            expect_fields_agree(words.c);
            const auto length = static_cast<uint8_t>(words.c & 0xffu);
            ASSERT_NE(length, 0u);
            offset += length;
        }
    }
}

TEST(PublicApiTest, MixedTierScanReturnsExpectedBoundaries)
{
    const std::array<uint8_t, 8> stream = {
        0x90, 0x0f, 0x58, 0xc1, 0xc5, 0xf8, 0x77, 0x90};
    for (int mode : {32, 64}) {
        std::vector<xendiza::DecodedInstruction> results;
        for (std::size_t offset = 0; offset < stream.size();) {
            auto words = decode_public(stream.data() + offset,
                stream.size() - offset, mode);
            const xendiza::DecodedInstruction result{words.c};
            ASSERT_TRUE(result.valid());
            results.push_back(result);
            offset += result.length();
        }
        ASSERT_EQ(results.size(), 4u);
        EXPECT_EQ(results[0].length(), 1);
        EXPECT_EQ(results[0].isa(), xendiza::IsaId::I86);
        EXPECT_TRUE(results[0].is_full());
        EXPECT_EQ(results[1].length(), 3);
        EXPECT_EQ(results[1].isa(), xendiza::IsaId::SSE);
        EXPECT_TRUE(results[1].is_isa_only());
        EXPECT_EQ(results[2].length(), 3);
        EXPECT_EQ(results[2].isa(), xendiza::IsaId::AVX);
        EXPECT_TRUE(results[2].is_isa_only());
        EXPECT_EQ(results[3].length(), 1);
        EXPECT_EQ(results[3].isa(), xendiza::IsaId::I86);
        EXPECT_TRUE(results[3].is_full());
    }
}

TEST(PublicApiTest, EmptyAndNullBuffersAreInsufficientBuffer)
{
    const auto bytes_span = gsl::span<const uint8_t>();
    const auto byte_span = gsl::span<const std::byte>();
    EXPECT_EQ(xendiza::Disasm<64>(bytes_span).value, 0xE100ull);
    EXPECT_EQ(xendiza::Disasm<32>(bytes_span).value, 0xE100ull);
    EXPECT_EQ(xendiza::Disasm<64>(byte_span).value, 0xE100ull);
    EXPECT_EQ(xendiza::Disasm<32>(byte_span).value, 0xE100ull);
    EXPECT_EQ(xendiza_disasm64(nullptr, 0).value, 0xE100ull);
    EXPECT_EQ(xendiza_disasm64(nullptr, 1024).value, 0xE100ull);
    EXPECT_EQ(xendiza_disasm32(nullptr, 0).value, 0xE100ull);
    EXPECT_EQ(xendiza_disasm32(nullptr, size_t{256}).value, 0xE100ull);
}

TEST(PublicApiTest, PrefixPrecedenceAndVectorLegality)
{
    const std::array<std::uint8_t, 7> rex_cancelled = {
        0x48, 0x66, 0x05, 0x00, 0x00, 0x00, 0x00};
    auto good = decode_public(rex_cancelled.data(), rex_cancelled.size(), 64);
    const xendiza::DecodedInstruction add{good.c};
    EXPECT_EQ(add.length(), 5);
    EXPECT_EQ(add.isa(), xendiza::IsaId::I86);
    EXPECT_EQ(add.opcode(), xendiza::InstructionId::ADD);
    EXPECT_TRUE(add.is_full());

    const std::array<uint8_t, 6> valid = {0x62, 0xf1, 0x7c, 0x40, 0x58, 0xc0};
    const std::array<uint8_t, 6> reserved = {0x62, 0xf1, 0x7c, 0x40, 0x28, 0xc0};
    const std::array<uint8_t, 3> bad_vzero = {0xc5, 0xf0, 0x77};
    const std::array<uint8_t, 6> forbidden = {0x62, 0xf1, 0x7c, 0xc9, 0x11, 0x00};
    {
        const auto v = decode_public(valid.data(), valid.size(), 64);
        EXPECT_EQ(v.c, v.cpp_uint8);
        EXPECT_EQ(v.cpp_uint8, v.cpp_byte);
        const xendiza::DecodedInstruction result{v.c};
        EXPECT_EQ(result.length(), 6);
        EXPECT_EQ(result.isa(), xendiza::IsaId::AVX512F_512);
        EXPECT_TRUE(result.is_isa_only());
    }
    for (int mode : {32, 64}) {
        const std::array<std::pair<const uint8_t*, std::size_t>, 3> rejected = {{
            {reserved.data(), reserved.size()},
            {bad_vzero.data(), bad_vzero.size()},
            {forbidden.data(), forbidden.size()},
        }};
        for (const auto& [bytes, count] : rejected) {
            const auto word = decode_public(bytes, count, mode);
            EXPECT_EQ(word.c, 0xE200ull);
            EXPECT_EQ(word.cpp_uint8, 0xE200ull);
            EXPECT_EQ(word.cpp_byte, 0xE200ull);
        }
    }
}

TEST(PublicApiTest, RepresentativeFamiliesAndModesHonorGeneratedTiers)
{
    struct Case {
        const char* name;
        std::array<uint8_t, 8> bytes;
        int mode;
        uint64_t word;
    };
    const std::array<Case, 9> cases = {{
        {"mmx", {0x0f, 0x6f, 0xc1, 0, 0, 0, 0, 0}, 64, 0x8d03},
        {"sse", {0x0f, 0x58, 0xc1, 0, 0, 0, 0, 0}, 64, 0xa803},
        {"0f38", {0x0f, 0x38, 0x00, 0xc1, 0, 0, 0, 0}, 64, 0xb304},
        {"3dnow", {0x0f, 0x0f, 0xc0, 0x0c, 0, 0, 0, 0}, 32, 0x0404},
        {"vzero", {0xc5, 0xf8, 0x77, 0, 0, 0, 0, 0}, 64, 0x0a03},
        {"evex", {0x62, 0xf1, 0x7c, 0x40, 0x58, 0xc0, 0, 0}, 64, 0x2006},
        {"xop32", {0x8f, 0xe8, 0x78, 0x85, 0xc0, 0x00, 0, 0}, 32, 0xc006},
        {"mvex64", {0x62, 0xf2, 0x79, 0x08, 0x18, 0x40, 0x00, 0}, 64, 0x7407},
        {"x87", {0xd9, 0xe8, 0, 0, 0, 0, 0, 0}, 64, 0xbf02},
    }};
    for (const auto& item : cases) {
        SCOPED_TRACE(item.name);
        const auto words = decode_public(item.bytes.data(), item.bytes.size(),
            item.mode);
        EXPECT_EQ(words.c, item.word);
        expect_fields_agree(words.c);
        const xendiza::DecodedInstruction result{words.c};
        EXPECT_TRUE(result.valid());
        EXPECT_TRUE(result.is_isa_only());
    }

    const std::array<uint8_t, 7> mvex = {
        0x62, 0xf2, 0x79, 0x08, 0x18, 0x40, 0x00};
    for (int mode : {32, 64}) {
        const auto words = decode_public(mvex.data(), mvex.size(), mode);
        EXPECT_EQ(words.c, mode == 32 ? 0xE200ull : 0x7407ull);
        expect_fields_agree(words.c);
    }
}
