#ifndef XENDIZA_C_H
#define XENDIZA_C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// One decoded instruction in a single 64-bit word.
//
//   bits  0.. 3  instruction length in bytes (1..15 on success, 0 on error)
//   bits  4..15  opcode id (12 bits)
//   bits 16..60  five 9-bit operand slots, slot i at 16 + 9 * i
//   bits 61..63  operand count (0..5)
//
// On failure the length nibble is zero and bits 4..11 hold the error code.
typedef struct xendiza_decoded_instruction_t {
    uint64_t value;
} xendiza_decoded_instruction_t;

#define XENDIZA_DECODED_LENGTH_BITS 4u
#define XENDIZA_DECODED_OPCODE_BITS 12u
#define XENDIZA_DECODED_OPERAND_BITS 9u
#define XENDIZA_DECODED_OPERAND_COUNT_BITS 3u
#define XENDIZA_DECODED_OPCODE_SHIFT XENDIZA_DECODED_LENGTH_BITS
#define XENDIZA_DECODED_OPERAND_SHIFT (XENDIZA_DECODED_OPCODE_SHIFT + XENDIZA_DECODED_OPCODE_BITS)
#define XENDIZA_DECODED_OPERAND_COUNT_SHIFT \
    (XENDIZA_DECODED_OPERAND_SHIFT + XENDIZA_DECODED_OPERAND_BITS * 5u)
#define XENDIZA_DECODED_LENGTH_MASK 0xfull
#define XENDIZA_DECODED_OPCODE_MASK 0xfffull
#define XENDIZA_DECODED_OPERAND_MASK 0x1ffull
#define XENDIZA_DECODED_OPERAND_COUNT_MASK 0x7ull
#define XENDIZA_MAX_OPERANDS 5u
// Failed results and out-of-range indices report this sentinel.
#define XENDIZA_OPERAND_INVALID 0xFFFFu

static inline uint8_t xendiza_decoded_instruction_length(const xendiza_decoded_instruction_t result)
{
    return (uint8_t)(result.value & XENDIZA_DECODED_LENGTH_MASK);
}

static inline int xendiza_decoded_instruction_valid(const xendiza_decoded_instruction_t result)
{
    return xendiza_decoded_instruction_length(result) != 0;
}

// Error code stored in a failed word; 0 for a successful one.  A failed word
// whose code byte is zero reports XENDIZA_ERROR_UNKNOWN (0xE0), matching the
// C++ accessor.
#define XENDIZA_ERROR_UNKNOWN 0xE0u

static inline uint8_t xendiza_decoded_instruction_error(const xendiza_decoded_instruction_t result)
{
    if (xendiza_decoded_instruction_valid(result)) {
        return 0;
    }
    const uint8_t code = (uint8_t)((result.value >> XENDIZA_DECODED_OPCODE_SHIFT) & 0xffull);
    return code == 0 ? (uint8_t)XENDIZA_ERROR_UNKNOWN : code;
}

// Instruction identity: the word without the length nibble, 0 on failure.
static inline uint64_t xendiza_decoded_instruction_id(const xendiza_decoded_instruction_t result)
{
    return xendiza_decoded_instruction_valid(result)
        ? (result.value >> XENDIZA_DECODED_OPCODE_SHIFT)
        : 0ull;
}

static inline uint16_t xendiza_decoded_instruction_opcode(const xendiza_decoded_instruction_t result)
{
    return xendiza_decoded_instruction_valid(result)
        ? (uint16_t)((result.value >> XENDIZA_DECODED_OPCODE_SHIFT) & XENDIZA_DECODED_OPCODE_MASK)
        : (uint16_t)0;
}

static inline uint8_t xendiza_decoded_instruction_operand_count(const xendiza_decoded_instruction_t result)
{
    return xendiza_decoded_instruction_valid(result)
        ? (uint8_t)((result.value >> XENDIZA_DECODED_OPERAND_COUNT_SHIFT)
            & XENDIZA_DECODED_OPERAND_COUNT_MASK)
        : (uint8_t)0;
}

// Operand in slot `index`.  Slots past the operand count read back as 0
// (Operand::noopr); on a failed word, and for indices past
// XENDIZA_MAX_OPERANDS, every slot reports XENDIZA_OPERAND_INVALID.
static inline uint16_t xendiza_decoded_instruction_operand(
    const xendiza_decoded_instruction_t result, size_t index)
{
    if (!xendiza_decoded_instruction_valid(result) || index >= XENDIZA_MAX_OPERANDS) {
        return XENDIZA_OPERAND_INVALID;
    }
    const uint32_t raw = (uint32_t)((result.value
                            >> (XENDIZA_DECODED_OPERAND_SHIFT + XENDIZA_DECODED_OPERAND_BITS * (uint32_t)index))
                             & XENDIZA_DECODED_OPERAND_MASK);
    return raw < XENDIZA_DECODED_OPERAND_MASK ? (uint16_t)raw : XENDIZA_OPERAND_INVALID;
}

xendiza_decoded_instruction_t xendiza_disasm64(const uint8_t* buffer, size_t size);
xendiza_decoded_instruction_t xendiza_disasm32(const uint8_t* buffer, size_t size);

#ifdef __cplusplus
}
#endif

#endif // XENDIZA_C_H
