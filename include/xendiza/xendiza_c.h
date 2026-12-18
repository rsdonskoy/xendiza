#ifndef XENDIZA_C_H
#define XENDIZA_C_H

#include <stddef.h>
#include <stdint.h>

#include "xendiza_ids.h"

#ifdef __cplusplus
extern "C" {
#endif

// One decoded instruction in a single 64-bit word.
//
//   bits  0.. 7  instruction length in bytes (1..15 on success, 0 on error)
//   bits  8..15  exact ISA id on success, or the error byte on failure
//   bits 16..31  instruction code (nonzero full tier, zero ISA-only tier)
//   bits 32..41  operand id 0
//   bits 42..51  operand id 1
//   bits 52..61  operand id 2 (inactive slots are zero)
//   bits 62..63  active operand count (0..3)
//
// The instruction code is the 16-bit mnemonic id; the composite identity is
// value >> 16 (code, ordered operands and count) and is reported by
// xendiza_decoded_instruction_id().  ISA-only successes and failures have a
// zero identity and code.
typedef struct xendiza_decoded_instruction_t {
    uint64_t value;
} xendiza_decoded_instruction_t;

#define XENDIZA_DECODED_LENGTH_BITS 8u
#define XENDIZA_DECODED_ISA_BITS 8u
#define XENDIZA_DECODED_OPCODE_BITS 16u
#define XENDIZA_DECODED_OPERAND_BITS 10u
#define XENDIZA_DECODED_OPERAND_COUNT_BITS 2u
#define XENDIZA_DECODED_LENGTH_SHIFT 0u
#define XENDIZA_DECODED_ISA_SHIFT 8u
#define XENDIZA_DECODED_OPCODE_SHIFT 16u
#define XENDIZA_DECODED_OPERAND_SHIFT 32u
#define XENDIZA_DECODED_OPERAND_COUNT_SHIFT 62u
#define XENDIZA_DECODED_LENGTH_MASK 0xffull
#define XENDIZA_DECODED_ISA_MASK 0xffull
#define XENDIZA_DECODED_OPCODE_MASK 0xffffull
#define XENDIZA_DECODED_OPERAND_MASK 0x3ffull
#define XENDIZA_DECODED_OPERAND_COUNT_MASK 0x3ull
#define XENDIZA_MAX_OPERANDS 3u

#define XENDIZA_ERROR_OK 0x00u
#define XENDIZA_ERROR_UNKNOWN 0xE0u
#define XENDIZA_ERROR_INSUFFICIENT_BUFFER 0xE1u
#define XENDIZA_ERROR_UNDEFINED_INSTRUCTION 0xE2u

static inline uint8_t xendiza_decoded_instruction_length(xendiza_decoded_instruction_t result)
{
    return (uint8_t)((result.value >> XENDIZA_DECODED_LENGTH_SHIFT) & XENDIZA_DECODED_LENGTH_MASK);
}

static inline int xendiza_decoded_instruction_valid(xendiza_decoded_instruction_t result)
{
    return xendiza_decoded_instruction_length(result) != 0;
}

static inline int xendiza_decoded_instruction_is_full(xendiza_decoded_instruction_t result)
{
    return xendiza_decoded_instruction_valid(result)
        && ((result.value >> XENDIZA_DECODED_OPCODE_SHIFT) & XENDIZA_DECODED_OPCODE_MASK) != 0;
}

static inline int xendiza_decoded_instruction_is_isa_only(xendiza_decoded_instruction_t result)
{
    return xendiza_decoded_instruction_valid(result)
        && ((result.value >> XENDIZA_DECODED_OPCODE_SHIFT) & XENDIZA_DECODED_OPCODE_MASK) == 0;
}

// Error code stored in a failed word; 0 for a successful one.  A failed word
// whose code byte is zero reports XENDIZA_ERROR_UNKNOWN (0xE0).
static inline uint8_t xendiza_decoded_instruction_error(xendiza_decoded_instruction_t result)
{
    if (xendiza_decoded_instruction_valid(result)) {
        return XENDIZA_ERROR_OK;
    }
    const uint8_t code = (uint8_t)((result.value >> XENDIZA_DECODED_ISA_SHIFT) & XENDIZA_DECODED_ISA_MASK);
    return code == 0 ? (uint8_t)XENDIZA_ERROR_UNKNOWN : code;
}

// Exact ISA id on success; XENDIZA_ISA_NONE on failure.
static inline xendiza_isa_id_t xendiza_decoded_instruction_isa(xendiza_decoded_instruction_t result)
{
    if (!xendiza_decoded_instruction_valid(result)) {
        return XENDIZA_ISA_NONE;
    }
    return (xendiza_isa_id_t)((uint8_t)((result.value >> XENDIZA_DECODED_ISA_SHIFT) & XENDIZA_DECODED_ISA_MASK));
}

// Instruction (mnemonic) code; zero on ISA-only and failed results.
static inline xendiza_instruction_id_t xendiza_decoded_instruction_opcode(xendiza_decoded_instruction_t result)
{
    if (!xendiza_decoded_instruction_is_full(result)) {
        return XENDIZA_INSTRUCTION_NONE;
    }
    return (xendiza_instruction_id_t)((uint16_t)((result.value >> XENDIZA_DECODED_OPCODE_SHIFT) & XENDIZA_DECODED_OPCODE_MASK));
}

// Composite identity: the word without length and ISA bytes.  Zero on
// ISA-only and failed results.
static inline uint64_t xendiza_decoded_instruction_id(xendiza_decoded_instruction_t result)
{
    if (!xendiza_decoded_instruction_is_full(result)) {
        return 0ull;
    }
    return result.value >> XENDIZA_DECODED_OPCODE_SHIFT;
}

static inline uint8_t xendiza_decoded_instruction_operand_count(xendiza_decoded_instruction_t result)
{
    if (!xendiza_decoded_instruction_is_full(result)) {
        return 0;
    }
    return (uint8_t)((result.value >> XENDIZA_DECODED_OPERAND_COUNT_SHIFT) & XENDIZA_DECODED_OPERAND_COUNT_MASK);
}

// Operand in slot `index`.  On a failed or ISA-only result, for indices at or
// past XENDIZA_MAX_OPERANDS, and for inactive slots, every read reports
// XENDIZA_OPERAND_INVALID.
static inline xendiza_operand_id_t xendiza_decoded_instruction_operand(
    xendiza_decoded_instruction_t result, size_t index)
{
    if (!xendiza_decoded_instruction_is_full(result)
        || index >= XENDIZA_MAX_OPERANDS
        || index >= (size_t)xendiza_decoded_instruction_operand_count(result)) {
        return XENDIZA_OPERAND_INVALID;
    }
    const uint16_t raw = (uint16_t)((result.value
            >> (XENDIZA_DECODED_OPERAND_SHIFT + XENDIZA_DECODED_OPERAND_BITS * (uint32_t)index))
        & XENDIZA_DECODED_OPERAND_MASK);
    return raw == 0 ? XENDIZA_OPERAND_INVALID : (xendiza_operand_id_t)raw;
}

xendiza_decoded_instruction_t xendiza_disasm64(const uint8_t* buffer, size_t size);
xendiza_decoded_instruction_t xendiza_disasm32(const uint8_t* buffer, size_t size);

#ifdef __cplusplus
}
#endif

#endif // XENDIZA_C_H
