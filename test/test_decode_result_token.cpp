#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <type_traits>

#include <xendiza/detail/instruction.hpp>
#include <xendiza/detail/simd.hpp>
#include <xendiza/detail/xendiza_common.hpp>
#include <xendiza/xendiza.hpp>
#include <xendiza/xendiza_c.h>

namespace xendiza {

namespace {

using detail::WithSibDispatch;
using detail::ResolveSibMarkers;
using detail::SimdWidenOperandRexW;
using detail::SimdShrinkOperand66;

// Fixtures built through the declared factory, one per operand count.
constexpr std::array<InstructionId, 6> kNopIds = {
    IID_0(NOP),
    IID_1(NOP, xmm),
    IID_2(NOP, xmm, m128),
    IID_3(NOP, xmm, m128, ymm),
    IID_4(NOP, xmm, m128, ymm, m256),
    IID_5(NOP, xmm, m128, ymm, m256, m256_vsib),
};

constexpr std::array<InstructionId, 6> kMovupsIds = {
    IID_0(MOVUPS),
    IID_1(MOVUPS, xmm),
    IID_2(MOVUPS, xmm, m128),
    IID_3(MOVUPS, xmm, m128, ymm),
    IID_4(MOVUPS, xmm, m128, ymm, m256),
    IID_5(MOVUPS, xmm, m128, ymm, m256, m256_vsib),
};

// Independent golden words computed from the documented layout:
//   length nibble | opcode << 4 | sum(operand_i << (16 + 9 i)) | count << 61
// Operand values: xmm=0x59, m128=0x6A, ymm=0xBB, m256=0xBC, m256_vsib=0xC0.
// Opcodes: NOP=0x1B1, MOVUPS=0x1A6.
constexpr std::array<uint64_t, 6> kGoldenNopLength1 = {
    0x1b11ull,
    0x2000000000591b11ull,
    0x40000000d4591b11ull,
    0x600002ecd4591b11ull,
    0x8005e2ecd4591b11ull,
    0xac05e2ecd4591b11ull,
};

constexpr std::array<uint64_t, 6> kGoldenMovupsLength15 = {
    0x1a6full,
    0x2000000000591a6full,
    0x40000000d4591a6full,
    0x600002ecd4591a6full,
    0x8005e2ecd4591a6full,
    0xac05e2ecd4591a6full,
};

constexpr std::array<Operand, 5> kOperandOrder = {
    Operand::xmm, Operand::m128, Operand::ymm, Operand::m256, Operand::m256_vsib,
};

// Constant-evaluated golden fixture (length 15, count 5).
constexpr DecodedInstruction kStaticGolden(15, kMovupsIds[5]);
static_assert(kStaticGolden.value == 0xac05e2ecd4591a6full);
static_assert(kStaticGolden.length() == 15);
static_assert(kStaticGolden.valid());
static_assert(kStaticGolden.error() == ErrorCode::OK);
static_assert(static_cast<uint16_t>(kStaticGolden.opcode()) == 0x1A6u);
static_assert(kStaticGolden.operand_count() == 5);
static_assert(kStaticGolden.operand(0) == Operand::xmm);
static_assert(kStaticGolden.operand(4) == Operand::m256_vsib);
static_assert(kStaticGolden.operand(5) == Operand::invalid);
static_assert(DecodedInstruction(1, kMovupsIds[5]).operand(4) == Operand::m256_vsib);
static_assert(DecodedInstruction(1, kMovupsIds[5]).instruction_id() == kStaticGolden.instruction_id());
static_assert(DecodedInstruction(16, kMovupsIds[5]).value == 0xE20ull);
static_assert(DecodedInstruction(0xE1, kMovupsIds[5]).value == 0xE10ull);
static_assert(DecodedInstruction(0, kMovupsIds[5]).error() == ErrorCode::UNKNOWN_ERROR);
static_assert(DecodedInstruction{}.error() == ErrorCode::UNKNOWN_ERROR);
static_assert(kStaticGolden.to_instruction_id().operand_count() == 5);
static_assert(kStaticGolden.operand(256) == Operand::invalid);
static_assert(kMovupsIds[5].with_operand(256, Operand::r8) == kMovupsIds[5]);
static_assert(kStaticGolden.with_length(257).error() == ErrorCode::UNDEFINED_INSTRUCTION);
static_assert(kMovupsIds[5].with_operand_count(2).canonical() == kMovupsIds[2]);

// One-slot replacement in constant evaluation preserves every other slot.
constexpr auto kSlotReplaced = [] {
    InstructionId id = IID_5(MOVUPS, r32, m32, stack_m32, xmm, ymm);
    id.set_operand(1, Operand::r64);
    return id;
}();
static_assert(kSlotReplaced.opcode() == OpcodeId::MOVUPS);
static_assert(kSlotReplaced.operand_count() == 5);
static_assert(kSlotReplaced.operand(0) == Operand::r32);
static_assert(kSlotReplaced.operand(1) == Operand::r64);
static_assert(kSlotReplaced.operand(2) == Operand::stack_m32);
static_assert(kSlotReplaced.operand(3) == Operand::xmm);
static_assert(kSlotReplaced.operand(4) == Operand::ymm);

// SIB dispatch rewrites the memory slot in place and preserves a 5-slot tail.
constexpr auto kSibTable = WithSibDispatch([] {
    std::array<InstructionId, 256> t{};
    for (int i = 0; i < 256; ++i) {
        t[i] = IID_5(MOVUPS, m32, r32, xmm, ymm, m256);
    }
    return t;
}());
static_assert(kSibTable[0x04].operand(0) == Operand::Sib_Mv);
static_assert(kSibTable[0x04].operand(1) == Operand::r32);
static_assert(kSibTable[0x04].operand(2) == Operand::xmm);
static_assert(kSibTable[0x04].operand(3) == Operand::ymm);
static_assert(kSibTable[0x04].operand(4) == Operand::m256);
static_assert(kSibTable[0x04].operand_count() == 5);
static_assert(kSibTable[0x04].opcode() == OpcodeId::MOVUPS);
static_assert(kSibTable[0x00].operand(0) == Operand::m32);
static_assert(kSibTable[0xC4].operand(0) == Operand::m32);

constexpr auto kSibResolvedStack = ResolveSibMarkers(
    IID_5(MOVUPS, Sib_Mv, Sib_Mw, xmm, ymm, m256), 0x24);
static_assert(kSibResolvedStack.operand(0) == Operand::stack_m32);
static_assert(kSibResolvedStack.operand(1) == Operand::stack_m16);
static_assert(kSibResolvedStack.operand(2) == Operand::xmm);
static_assert(kSibResolvedStack.operand(3) == Operand::ymm);
static_assert(kSibResolvedStack.operand(4) == Operand::m256);
static_assert(kSibResolvedStack.operand_count() == 5);
static_assert(kSibResolvedStack.opcode() == OpcodeId::MOVUPS);

constexpr auto kSibResolvedPlain = ResolveSibMarkers(
    IID_5(MOVUPS, Sib_Mv, Sib_Mw, xmm, ymm, m256), 0x20);
static_assert(kSibResolvedPlain.operand(0) == Operand::m32);
static_assert(kSibResolvedPlain.operand(1) == Operand::m16);
static_assert(kSibResolvedPlain.operand(2) == Operand::xmm);
static_assert(kSibResolvedPlain.operand_count() == 5);

// Width fixups applied through slot replacement keep the rest of the identity.
constexpr auto kWidened = [] {
    InstructionId id = IID_5(MOVUPS, r32, m32, stack_m32, xmm, ymm);
    id.set_operand(0, SimdWidenOperandRexW(id.operand(0)));
    id.set_operand(1, SimdWidenOperandRexW(id.operand(1)));
    id.set_operand(2, SimdWidenOperandRexW(id.operand(2)));
    return id;
}();
static_assert(kWidened.operand(0) == Operand::r64);
static_assert(kWidened.operand(1) == Operand::m64);
static_assert(kWidened.operand(2) == Operand::stack_m64);
static_assert(kWidened.operand(3) == Operand::xmm);
static_assert(kWidened.operand(4) == Operand::ymm);
static_assert(kWidened.operand_count() == 5);
static_assert(kWidened.opcode() == OpcodeId::MOVUPS);

constexpr auto kShrunk = [] {
    InstructionId id = IID_5(MOVUPS, r32, m32, stack_m32, xmm, ymm);
    id.set_operand(0, SimdShrinkOperand66(id.operand(0)));
    id.set_operand(1, SimdShrinkOperand66(id.operand(1)));
    id.set_operand(2, SimdShrinkOperand66(id.operand(2)));
    return id;
}();
static_assert(kShrunk.operand(0) == Operand::r16);
static_assert(kShrunk.operand(1) == Operand::m16);
static_assert(kShrunk.operand(2) == Operand::stack_m32); // unmarked width passes through
static_assert(kShrunk.operand(3) == Operand::xmm);
static_assert(kShrunk.operand(4) == Operand::ymm);
static_assert(kShrunk.operand_count() == 5);
static_assert(kShrunk.opcode() == OpcodeId::MOVUPS);

constexpr auto kMalformedCount6 = [] {
    DecodedInstruction w(2, kMovupsIds[5]);
    w.value = (w.value & ~(uint64_t{7} << 61)) | (uint64_t{6} << 61);
    return w;
}();
static_assert(kMalformedCount6.valid());
static_assert(kMalformedCount6.to_instruction_id().value == 0);
static_assert(kMalformedCount6.to_instruction_id().operand_count() == 0);
static_assert(kMalformedCount6.with_length(3).value == 0xE00ull);

constexpr auto kMalformedCount7 = [] {
    DecodedInstruction w(2, kMovupsIds[5]);
    w.value = (w.value & ~(uint64_t{7} << 61)) | (uint64_t{7} << 61);
    return w;
}();
static_assert(kMalformedCount7.valid());
static_assert(kMalformedCount7.to_instruction_id().value == 0);
static_assert(kMalformedCount7.with_length(3).value == 0xE00ull);

constexpr auto kValidCount5 = DecodedInstruction(2, kMovupsIds[5]);
static_assert(kValidCount5.to_instruction_id().value == kMovupsIds[5].value);
static_assert(kValidCount5.to_instruction_id().operand_count() == 5);
static_assert(kValidCount5.with_length(15).value
              == DecodedInstruction(15, kMovupsIds[5]).value);

} // namespace

TEST(DecodeResultToken, ConstexprFixturesAndDescriptorTransforms)
{
    EXPECT_EQ(kStaticGolden.value, 0xac05e2ecd4591a6full);
    EXPECT_EQ(kStaticGolden.operand(4), Operand::m256_vsib);
    EXPECT_EQ(kSlotReplaced.operand(1), Operand::r64);
    EXPECT_EQ(kSlotReplaced.operand(2), Operand::stack_m32);
    EXPECT_EQ(kSibTable[0x04].operand(0), Operand::Sib_Mv);
    EXPECT_EQ(kSibTable[0x04].operand(4), Operand::m256);
    EXPECT_EQ(kSibResolvedStack.operand(0), Operand::stack_m32);
    EXPECT_EQ(kSibResolvedStack.operand(1), Operand::stack_m16);
    EXPECT_EQ(kSibResolvedPlain.operand(0), Operand::m32);
    EXPECT_EQ(kWidened.operand(1), Operand::m64);
    EXPECT_EQ(kWidened.operand(4), Operand::ymm);
    EXPECT_EQ(kShrunk.operand(0), Operand::r16);
    EXPECT_EQ(kShrunk.operand(2), Operand::stack_m32);
    EXPECT_EQ(kSibResolvedStack.opcode(), OpcodeId::MOVUPS);
    EXPECT_EQ(kSibResolvedStack.operand_count(), 5);
}

TEST(DecodeResultToken, GoldenWordsZeroThroughFiveOperands)
{
    for (uint8_t count = 0; count <= 5; ++count) {
        const DecodedInstruction nop(1, kNopIds[count]);
        const DecodedInstruction movups(15, kMovupsIds[count]);

        EXPECT_EQ(nop.value, kGoldenNopLength1[count]) << "count=" << int(count);
        EXPECT_EQ(movups.value, kGoldenMovupsLength15[count]) << "count=" << int(count);

        EXPECT_EQ(nop.operand_count(), count);
        EXPECT_EQ(movups.operand_count(), count);

        for (uint8_t i = 0; i < 5; ++i) {
            if (i < count) {
                EXPECT_EQ(nop.operand(i), kOperandOrder[i]) << "count=" << int(count) << " slot=" << int(i);
                EXPECT_EQ(movups.operand(i), kOperandOrder[i]) << "count=" << int(count) << " slot=" << int(i);
            } else {
                EXPECT_EQ(nop.operand(i), Operand::noopr) << "count=" << int(count) << " slot=" << int(i);
                EXPECT_EQ(movups.operand(i), Operand::noopr) << "count=" << int(count) << " slot=" << int(i);
            }
            EXPECT_EQ(nop.operand(static_cast<uint8_t>(i + 5)), Operand::invalid);
        }
    }
}

TEST(DecodeResultToken, GoldenAccessors)
{
    const DecodedInstruction w(15, kMovupsIds[5]);
    EXPECT_EQ(w.value, 0xac05e2ecd4591a6full);
    EXPECT_EQ(w.length(), 15);
    EXPECT_TRUE(w.valid());
    EXPECT_EQ(w.error(), ErrorCode::OK);
    EXPECT_EQ(w.instruction_id(), 0xac05e2ecd4591a6full >> 4);
    EXPECT_EQ(static_cast<uint16_t>(w.opcode()), 0x1A6u);
    EXPECT_EQ(w.operand_count(), 5);
    EXPECT_EQ(w.operand(0), Operand::xmm);
    EXPECT_EQ(w.operand(1), Operand::m128);
    EXPECT_EQ(w.operand(2), Operand::ymm);
    EXPECT_EQ(w.operand(3), Operand::m256);
    EXPECT_EQ(w.operand(4), Operand::m256_vsib);
    EXPECT_EQ(w.operand(5), Operand::invalid);
    EXPECT_EQ(w.operand(255), Operand::invalid);

    const InstructionId back = w.to_instruction_id();
    EXPECT_EQ(back.opcode(), OpcodeId::MOVUPS);
    EXPECT_EQ(back.operand_count(), 5);
    for (uint8_t i = 0; i < 5; ++i) {
        EXPECT_EQ(back.operand(i), kOperandOrder[i]);
    }
}

TEST(DecodeResultToken, SameFormDifferentLengthsShareIdentity)
{
    const DecodedInstruction one(1, kNopIds[1]);
    const DecodedInstruction two(2, kNopIds[1]);
    EXPECT_EQ(one.value, 0x2000000000591b11ull);
    EXPECT_EQ(two.value, 0x2000000000591b12ull);
    EXPECT_EQ(one.instruction_id(), two.instruction_id());
    EXPECT_EQ(one.opcode(), two.opcode());
    EXPECT_EQ(one.operand_count(), two.operand_count());
    EXPECT_NE(one.length(), two.length());
    EXPECT_EQ(one.with_length(2).value, two.value);
    EXPECT_EQ(two.with_length(1).value, one.value);
}

TEST(DecodeResultToken, ZeroInitializationFailsClosed)
{
    const DecodedInstruction w{};
    EXPECT_EQ(w.value, 0ull);
    EXPECT_EQ(w.length(), 0);
    EXPECT_FALSE(w.valid());
    EXPECT_EQ(w.error(), ErrorCode::UNKNOWN_ERROR);
    EXPECT_EQ(w.instruction_id(), 0ull);
    EXPECT_EQ(w.opcode(), OpcodeId::INVALID_OPCODE);
    EXPECT_EQ(w.operand_count(), 0);
    for (uint8_t i = 0; i < 8; ++i) {
        EXPECT_EQ(w.operand(i), Operand::invalid) << "index=" << int(i);
    }

    xendiza_decoded_instruction_t c{};
    EXPECT_EQ(xendiza_decoded_instruction_length(c), 0);
    EXPECT_FALSE(xendiza_decoded_instruction_valid(c));
    EXPECT_EQ(xendiza_decoded_instruction_error(c), 0xE0u);
    EXPECT_EQ(xendiza_decoded_instruction_id(c), 0ull);
    EXPECT_EQ(xendiza_decoded_instruction_opcode(c), 0u);
    EXPECT_EQ(xendiza_decoded_instruction_operand_count(c), 0u);
    for (uint8_t i = 0; i < 8; ++i) {
        EXPECT_EQ(xendiza_decoded_instruction_operand(c, i), XENDIZA_OPERAND_INVALID)
            << "index=" << int(i);
    }
}

TEST(DecodeResultToken, ErrorWordsUseZeroLengthAndFixedCodeBits)
{
    const InstructionId id = kMovupsIds[5];

    for (uint32_t code = 0xE0; code <= 0xEF; ++code) {
        const DecodedInstruction w(static_cast<uint8_t>(code), id);
        EXPECT_EQ(w.value, static_cast<uint64_t>(code) << 4) << "code=" << std::hex << code;
        EXPECT_EQ(w.length(), 0);
        EXPECT_FALSE(w.valid());
        EXPECT_EQ(static_cast<uint8_t>(w.error()), static_cast<uint8_t>(code));
        EXPECT_EQ(w.instruction_id(), 0ull);
        EXPECT_EQ(w.opcode(), OpcodeId::INVALID_OPCODE);
        EXPECT_EQ(w.operand_count(), 0);
        for (uint8_t i = 0; i < 8; ++i) {
            EXPECT_EQ(w.operand(i), Operand::invalid);
        }
    }

    const DecodedInstruction too_long(16, id);
    EXPECT_EQ(too_long.value, 0xE20ull);
    EXPECT_EQ(too_long.error(), ErrorCode::UNDEFINED_INSTRUCTION);
    EXPECT_EQ(too_long.length(), 0);
    EXPECT_EQ(too_long.with_length(15).value, 0xE20ull);

    const DecodedInstruction zero_length(0, id);
    EXPECT_EQ(zero_length.value, 0xE00ull);
    EXPECT_EQ(zero_length.error(), ErrorCode::UNKNOWN_ERROR);
}

TEST(DecodeResultToken, LegacyErrorConstants)
{
    EXPECT_EQ(detail::ERR_UNDEFINED_INSTRUCTION.value, 0xE20ull);
    EXPECT_EQ(detail::ERR_INSUFFICIENT_BUFFER.value, 0xE10ull);
    EXPECT_EQ(detail::ERR_UNIMPLEMENTED_DISASM.value, 0xE30ull);
    EXPECT_EQ(detail::ERR_UNDEFINED_INSTRUCTION.error(), ErrorCode::UNDEFINED_INSTRUCTION);
    EXPECT_EQ(detail::ERR_INSUFFICIENT_BUFFER.error(), ErrorCode::INSUFFICIENT_BUFFER);
    EXPECT_EQ(detail::ERR_UNIMPLEMENTED_DISASM.error(), ErrorCode::UNIMPLEMENTED_DISASM);

    const auto insufficient_in_c = xendiza::Disasm<64>(gsl::span<const uint8_t>());
    EXPECT_EQ(insufficient_in_c.value, 0xE10ull);
    EXPECT_EQ(insufficient_in_c.length(), 0);
    EXPECT_EQ(insufficient_in_c.error(), ErrorCode::INSUFFICIENT_BUFFER);
}

TEST(DecodeResultToken, RuntimeBoundaryRejections)
{
    for (const size_t count : {6u, 7u, 8u, 9u, 256u}) {
        const auto id = kMovupsIds[5].with_operand_count(count);
        EXPECT_FALSE(id.valid());
        EXPECT_EQ(DecodedInstruction(1, id).error(), ErrorCode::UNKNOWN_ERROR);
    }
    for (const auto opcode : {0x1001u, 0xFFFFu}) {
        const auto id = kMovupsIds[5].with_opcode(static_cast<OpcodeId>(opcode));
        EXPECT_FALSE(id.valid());
        EXPECT_EQ(DecodedInstruction(1, id).error(), ErrorCode::UNKNOWN_ERROR);
    }
    {
        InstructionId id = kMovupsIds[5];
        id.set_operand_count(6);
        const DecodedInstruction w(1, id);
        EXPECT_EQ(w.value, 0xE00ull);
        EXPECT_EQ(w.error(), ErrorCode::UNKNOWN_ERROR);
        for (uint8_t i = 0; i < 8; ++i) {
            EXPECT_EQ(w.operand(i), Operand::invalid);
        }
    }
    {
        InstructionId id = kMovupsIds[5];
        id.set_opcode(static_cast<OpcodeId>(0x1000));
        EXPECT_EQ(DecodedInstruction(1, id).value, 0xE00ull);
    }
    {
        InstructionId id = kMovupsIds[5];
        id.set_opcode(static_cast<OpcodeId>(0xFFF));
        const DecodedInstruction w(1, id);
        EXPECT_TRUE(w.valid());
        EXPECT_EQ(static_cast<uint16_t>(w.opcode()), 0xFFFu);
    }
    {
        InstructionId id = IID_2(NOP, xmm, m128);
        id.set_operand(0, Operand::invalid);
        EXPECT_EQ(DecodedInstruction(1, id).value, 0xE00ull);
    }
    {
        InstructionId id = IID_2(NOP, xmm, m128);
        id.set_operand(1, static_cast<Operand>(511));
        EXPECT_EQ(DecodedInstruction(1, id).value, 0xE00ull);
    }
    {
        // Inactive slots never reach the packer's validation.
        InstructionId id = IID_1(NOP, xmm);
        id.set_operand(1, Operand::invalid);
        id.set_operand(4, static_cast<Operand>(511));
        const DecodedInstruction w(1, id);
        EXPECT_EQ(w.value, 0x2000000000591b11ull);
        EXPECT_EQ(w.error(), ErrorCode::OK);
    }
}

TEST(DecodeResultToken, MalformedCountsRejectBeforeUnpacking)
{
    const DecodedInstruction valid(2, kMovupsIds[5]);
    for (uint8_t count = 5; count <= 7; ++count) {
        DecodedInstruction raw(2, kMovupsIds[5]);
        raw.value = (raw.value & ~(uint64_t{7} << 61))
                  | (uint64_t{count} << 61);
        EXPECT_TRUE(raw.valid()) << "count=" << int(count);
        EXPECT_EQ(raw.operand_count(), count);
        if (count == 5) {
            EXPECT_EQ(raw.to_instruction_id().value,
                      kMovupsIds[5].value);
            EXPECT_EQ(raw.with_length(15).value, valid.with_length(15).value);
        } else {
            const InstructionId unpacked = raw.to_instruction_id();
            EXPECT_EQ(unpacked.value, 0ull) << "count=" << int(count);
            EXPECT_EQ(unpacked.operand_count(), 0) << "count=" << int(count);
            EXPECT_EQ(raw.with_length(3).value, 0xE00ull)
                << "count=" << int(count);
            EXPECT_EQ(raw.with_length(3).error(), ErrorCode::UNKNOWN_ERROR);
        }
    }
}

TEST(DecodeResultToken, InvalidRawSlotReadsBackAsInvalid)
{
    // Hand-built word: length 1, opcode NOP, count 1, slot 0 = raw 511.
    DecodedInstruction raw{};
    raw.value = 0x2000000001ff1b11ull;
    EXPECT_TRUE(raw.valid());
    EXPECT_EQ(raw.operand(0), Operand::invalid);
    EXPECT_EQ(raw.instruction_id(), 0x2000000001ff1b11ull >> 4);

    xendiza_decoded_instruction_t c{ 0x2000000001ff1b11ull };
    EXPECT_EQ(xendiza_decoded_instruction_operand(c, 0), XENDIZA_OPERAND_INVALID);
}

TEST(DecodeResultToken, FactoryCountsOrderAndUnusedSlots)
{
    const InstructionId id5 = kMovupsIds[5];
    EXPECT_EQ(id5.opcode(), OpcodeId::MOVUPS);
    EXPECT_EQ(id5.operand_count(), 5);
    for (uint8_t i = 0; i < 5; ++i) {
        EXPECT_EQ(id5.operand(i), kOperandOrder[i]);
    }

    const InstructionId id2 = IID_2(MOVUPS, xmm, m128);
    EXPECT_EQ(id2.operand_count(), 2);
    EXPECT_EQ(id2.operand(0), Operand::xmm);
    EXPECT_EQ(id2.operand(1), Operand::m128);
    for (uint8_t i = 2; i < 5; ++i) {
        EXPECT_EQ(id2.operand(i), Operand::noopr);
    }

    const InstructionId invalid = IID_INVALID;
    EXPECT_EQ(invalid.opcode(), OpcodeId::INVALID_OPCODE);
    EXPECT_EQ(invalid.operand_count(), 0);
    for (uint8_t i = 0; i < 5; ++i) {
        EXPECT_EQ(invalid.operand(i), Operand::noopr);
    }
}

TEST(DecodeResultToken, DispatchTagsSurvivePacking)
{
    constexpr DecodeTableEntry entry = DTE(0xA1, IID(MOVUPS, xmm, m128, ymm, m256));
    EXPECT_EQ(entry.tag.dispatch_code, 0xA1);
    EXPECT_EQ(entry.instr_id.opcode(), OpcodeId::MOVUPS);
    EXPECT_EQ(entry.instr_id.operand_count(), 4);
    EXPECT_EQ(entry.instr_id.operand(3), Operand::m256);
    // Packing at the resolved length leaves the tag untouched.
    const DecodedInstruction w(5, entry.instr_id);
    EXPECT_EQ(w.length(), 5);
    EXPECT_EQ(entry.tag.dispatch_code, 0xA1);
    EXPECT_EQ(w.operand(3), Operand::m256);
    EXPECT_EQ(w.operand(4), Operand::noopr);

    constexpr DecodeTableEntry fixed = DTE(1, IID(NOP));
    EXPECT_EQ(fixed.tag.instr_len, 1);
    EXPECT_EQ(fixed.instr_id.opcode(), OpcodeId::NOP);
    EXPECT_EQ(fixed.instr_id.operand_count(), 0);
}

TEST(DecodeResultToken, CompiledInVariantsAgree)
{
    const std::array<uint8_t, 1> code { 0x90 };
    const auto cpp64 = xendiza::Disasm<64>(gsl::span<const uint8_t>(code));
    const auto cpp32 = xendiza::Disasm<32>(gsl::span<const uint8_t>(code));
    const auto c64 = xendiza_disasm64(code.data(), code.size());
    const auto c32 = xendiza_disasm32(code.data(), code.size());

    EXPECT_EQ(cpp64.value, 0x1b11ull);
    EXPECT_EQ(cpp32.value, 0x1b11ull);
    EXPECT_EQ(c64.value, cpp64.value);
    EXPECT_EQ(c32.value, cpp32.value);
    EXPECT_EQ(xendiza_decoded_instruction_length(c64), 1);
    EXPECT_TRUE(xendiza_decoded_instruction_valid(c64));
    EXPECT_EQ(xendiza_decoded_instruction_error(c64), 0u);
    EXPECT_EQ(xendiza_decoded_instruction_id(c64), cpp64.instruction_id());
    EXPECT_EQ(xendiza_decoded_instruction_opcode(c64), 0x1B1u);
    EXPECT_EQ(xendiza_decoded_instruction_operand_count(c64), 0u);
    EXPECT_EQ(xendiza_decoded_instruction_operand(c64, 0), 0u);
}

TEST(DecodeResultToken, AccessorsExposeFiveSlotWordsInC)
{
    xendiza_decoded_instruction_t c{ 0xac05e2ecd4591a6full };
    EXPECT_EQ(xendiza_decoded_instruction_length(c), 15);
    EXPECT_TRUE(xendiza_decoded_instruction_valid(c));
    EXPECT_EQ(xendiza_decoded_instruction_error(c), 0u);
    EXPECT_EQ(xendiza_decoded_instruction_id(c), 0xac05e2ecd4591a6full >> 4);
    EXPECT_EQ(xendiza_decoded_instruction_opcode(c), 0x1A6u);
    EXPECT_EQ(xendiza_decoded_instruction_operand_count(c), 5);
    EXPECT_EQ(xendiza_decoded_instruction_operand(c, 0), 0x0059u);
    EXPECT_EQ(xendiza_decoded_instruction_operand(c, 1), 0x006Au);
    EXPECT_EQ(xendiza_decoded_instruction_operand(c, 2), 0x00BBu);
    EXPECT_EQ(xendiza_decoded_instruction_operand(c, 3), 0x00BCu);
    EXPECT_EQ(xendiza_decoded_instruction_operand(c, 4), 0x00C0u);
    EXPECT_EQ(xendiza_decoded_instruction_operand(c, 5), XENDIZA_OPERAND_INVALID);

    xendiza_decoded_instruction_t err{ 0xE10ull };
    EXPECT_EQ(xendiza_decoded_instruction_length(err), 0);
    EXPECT_FALSE(xendiza_decoded_instruction_valid(err));
    EXPECT_EQ(xendiza_decoded_instruction_error(err), 0xE1u);
    EXPECT_EQ(xendiza_decoded_instruction_id(err), 0ull);
    EXPECT_EQ(xendiza_decoded_instruction_opcode(err), 0u);
    EXPECT_EQ(xendiza_decoded_instruction_operand_count(err), 0u);
    for (uint8_t i = 0; i < 8; ++i) {
        EXPECT_EQ(xendiza_decoded_instruction_operand(err, i), XENDIZA_OPERAND_INVALID);
    }
}

TEST(DecodeResultToken, ResultIsAStableEightByteWord)
{
    static_assert(sizeof(DecodedInstruction) == 8);
    static_assert(sizeof(xendiza_decoded_instruction_t) == 8);
    static_assert(std::is_trivially_copyable_v<DecodedInstruction>);
    static_assert(std::is_standard_layout_v<DecodedInstruction>);
    static_assert(std::is_trivially_copyable_v<xendiza_decoded_instruction_t>);
    EXPECT_EQ(sizeof(DecodedInstruction), sizeof(xendiza_decoded_instruction_t));
}

} // namespace xendiza
