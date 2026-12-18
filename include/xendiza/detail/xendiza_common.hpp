#ifndef XENDIZA_COMMON_HPP
#define XENDIZA_COMMON_HPP

#include <xendiza/xendiza_ids.hpp>

#include <cstddef>
#include <cstdint>
#include <gsl/span>

namespace xendiza {

// Decode failure codes carried in bits 8..15 of a zero-length result word.
// A failed word whose code byte is zero reports UNKNOWN_ERROR.
enum class ErrorCode : uint8_t {
    OK = 0x00,
    UNKNOWN_ERROR = 0xE0,
    INSUFFICIENT_BUFFER = 0xE1,
    UNDEFINED_INSTRUCTION = 0xE2,
};

inline constexpr uint8_t kMaxOperands = 3;

// Packed decode word layout (bit zero is least significant):
//   bits  0.. 7  decoded length in bytes (1..15 on success, 0 on error)
//   bits  8..15  exact ISA id on success, or the error byte on failure
//   bits 16..31  instruction code (nonzero full tier, zero ISA-only tier)
//   bits 32..41  operand id 0
//   bits 42..51  operand id 1
//   bits 52..61  operand id 2 (inactive slots are zero)
//   bits 62..63  active operand count (0..3)
//
// The preview token uses an explicit two-bit operand count because active
// operand payloads are 10 bits wide and ids occupy 1..1023.
inline constexpr uint32_t kDecodedLengthBits = 8;
inline constexpr uint32_t kDecodedIsaBits = 8;
inline constexpr uint32_t kDecodedOpcodeBits = 16;
inline constexpr uint32_t kDecodedOperandBits = 10;
inline constexpr uint32_t kDecodedOperandCountBits = 2;
inline constexpr uint32_t kDecodedLengthShift = 0;
inline constexpr uint32_t kDecodedIsaShift = 8;
inline constexpr uint32_t kDecodedOpcodeShift = 16;
inline constexpr uint32_t kDecodedOperandShift = 32;
inline constexpr uint32_t kDecodedOperandCountShift = 62;
inline constexpr uint64_t kDecodedLengthMask = (uint64_t{1} << kDecodedLengthBits) - 1;
inline constexpr uint64_t kDecodedIsaMask = (uint64_t{1} << kDecodedIsaBits) - 1;
inline constexpr uint64_t kDecodedOpcodeMask = (uint64_t{1} << kDecodedOpcodeBits) - 1;
inline constexpr uint64_t kDecodedOperandMask = (uint64_t{1} << kDecodedOperandBits) - 1;
inline constexpr uint64_t kDecodedOperandCountMask = (uint64_t{1} << kDecodedOperandCountBits) - 1;

static_assert(kDecodedOperandCountShift + kDecodedOperandCountBits == 64,
    "decoded word layout must fill 64 bits exactly");

// One decoded instruction.  The instruction code is the 16-bit mnemonic id
// from InstructionId; instruction_id() is the composite 48-bit identity
// (code, three ordered operands and count) and equals value >> 16 for a full
// result.  ISA-only successes and failures have a zero identity and code.
struct DecodedInstruction {
    uint64_t value = 0;

    constexpr DecodedInstruction() noexcept = default;
    constexpr explicit DecodedInstruction(const uint64_t raw) noexcept : value(raw) {}

    constexpr auto operator==(const DecodedInstruction&) const noexcept -> bool = default;

    constexpr auto length() const noexcept -> uint8_t
    {
        return static_cast<uint8_t>((value >> kDecodedLengthShift) & kDecodedLengthMask);
    }

    constexpr auto valid() const noexcept -> bool
    {
        return length() != 0;
    }

    constexpr auto error() const noexcept -> ErrorCode
    {
        if (valid()) return ErrorCode::OK;
        const auto code = static_cast<uint8_t>(
            (value >> kDecodedIsaShift) & kDecodedIsaMask);
        return code == 0 ? ErrorCode::UNKNOWN_ERROR : static_cast<ErrorCode>(code);
    }

    constexpr auto isa() const noexcept -> IsaId
    {
        if (!valid()) return IsaId::NONE;
        return static_cast<IsaId>((value >> kDecodedIsaShift) & kDecodedIsaMask);
    }

    // A full success has a nonzero instruction code.
    constexpr auto is_full() const noexcept -> bool
    {
        return valid() && ((value >> kDecodedOpcodeShift) & kDecodedOpcodeMask) != 0;
    }

    // An ISA-only success is valid with a zero instruction code.  Families
    // with more than three operands are reported in this tier.
    constexpr auto is_isa_only() const noexcept -> bool
    {
        return valid() && ((value >> kDecodedOpcodeShift) & kDecodedOpcodeMask) == 0;
    }

    // The mnemonic code.  Zero on ISA-only and failed results.
    constexpr auto opcode() const noexcept -> InstructionId
    {
        if (!is_full()) return InstructionId::NONE;
        return static_cast<InstructionId>(
            (value >> kDecodedOpcodeShift) & kDecodedOpcodeMask);
    }

    // The composite identity; differs from opcode() which returns only the
    // 16-bit instruction code.
    constexpr auto instruction_id() const noexcept -> uint64_t
    {
        if (!is_full()) return 0;
        return value >> kDecodedOpcodeShift;
    }

    constexpr auto operand_count() const noexcept -> uint8_t
    {
        if (!is_full()) return 0;
        return static_cast<uint8_t>(
            (value >> kDecodedOperandCountShift) & kDecodedOperandCountMask);
    }

    constexpr auto operand(const std::size_t index) const noexcept -> Operand
    {
        if (!is_full() || index >= kMaxOperands || index >= operand_count()) {
            return Operand::INVALID;
        }
        const auto raw = static_cast<uint16_t>(
            (value >> (kDecodedOperandShift + kDecodedOperandBits * index))
            & kDecodedOperandMask);
        return raw == 0 ? Operand::INVALID : static_cast<Operand>(raw);
    }
};

static_assert(sizeof(DecodedInstruction) == 8,
    "DecodedInstruction must stay one eight-byte word");

} // namespace xendiza

#endif // XENDIZA_COMMON_HPP
