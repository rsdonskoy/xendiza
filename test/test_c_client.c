#include <stdint.h>
#include <stdio.h>

#include <xendiza/xendiza_c.h>

static int failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++failures;                                                      \
        }                                                                    \
    } while (0)

int main(void)
{
    /* Both disassembly entry points return the same packed word for NOP. */
    const uint8_t nop[] = { 0x90 };
    const xendiza_decoded_instruction_t w64 = xendiza_disasm64(nop, 1);
    const xendiza_decoded_instruction_t w32 = xendiza_disasm32(nop, 1);
    CHECK(w64.value == 0x1b11ull);
    CHECK(w32.value == 0x1b11ull);
    CHECK(xendiza_decoded_instruction_length(w64) == 1);
    CHECK(xendiza_decoded_instruction_valid(w64));
    CHECK(xendiza_decoded_instruction_error(w64) == 0);
    CHECK(xendiza_decoded_instruction_id(w64) == (0x1b11ull >> 4));
    CHECK(xendiza_decoded_instruction_opcode(w64) == 0x1B1u);
    CHECK(xendiza_decoded_instruction_operand_count(w64) == 0);
    CHECK(xendiza_decoded_instruction_operand(w64, 0) == 0u);

    /* Five-slot word shared with the C++ golden fixture. */
    const xendiza_decoded_instruction_t five = { 0xac05e2ecd4591a6full };
    CHECK(xendiza_decoded_instruction_length(five) == 15);
    CHECK(xendiza_decoded_instruction_valid(five));
    CHECK(xendiza_decoded_instruction_error(five) == 0);
    CHECK(xendiza_decoded_instruction_id(five) == (0xac05e2ecd4591a6full >> 4));
    CHECK(xendiza_decoded_instruction_opcode(five) == 0x1A6u);
    CHECK(xendiza_decoded_instruction_operand_count(five) == 5);
    CHECK(xendiza_decoded_instruction_operand(five, 0) == 0x0059u);
    CHECK(xendiza_decoded_instruction_operand(five, 1) == 0x006Au);
    CHECK(xendiza_decoded_instruction_operand(five, 2) == 0x00BBu);
    CHECK(xendiza_decoded_instruction_operand(five, 3) == 0x00BCu);
    CHECK(xendiza_decoded_instruction_operand(five, 4) == 0x00C0u);
    CHECK(xendiza_decoded_instruction_operand(five, 5) == XENDIZA_OPERAND_INVALID);
    CHECK(xendiza_decoded_instruction_operand(five, 256) == XENDIZA_OPERAND_INVALID);

    /* Error words: zero length, code in bits 4..11, no exposed identity. */
    const xendiza_decoded_instruction_t err = { 0xE10ull };
    CHECK(xendiza_decoded_instruction_length(err) == 0);
    CHECK(!xendiza_decoded_instruction_valid(err));
    CHECK(xendiza_decoded_instruction_error(err) == 0xE1u);
    CHECK(xendiza_decoded_instruction_id(err) == 0ull);
    CHECK(xendiza_decoded_instruction_opcode(err) == 0u);
    CHECK(xendiza_decoded_instruction_operand_count(err) == 0u);
    CHECK(xendiza_decoded_instruction_operand(err, 0) == XENDIZA_OPERAND_INVALID);
    CHECK(xendiza_decoded_instruction_operand(err, 4) == XENDIZA_OPERAND_INVALID);

    const xendiza_decoded_instruction_t zero = { 0 };
    CHECK(xendiza_decoded_instruction_error(zero) == 0xE0u);
    CHECK(xendiza_decoded_instruction_operand(zero, 0) == XENDIZA_OPERAND_INVALID);

    /* Truncated input is INSUFFICIENT_BUFFER (0xE1) with zero length. */
    const xendiza_decoded_instruction_t empty = xendiza_disasm64(nop, 0);
    CHECK(empty.value == 0xE10ull);
    CHECK(xendiza_decoded_instruction_error(empty) == 0xE1u);

    /* A 9-bit all-ones raw slot reads back as invalid, never as an operand. */
    const xendiza_decoded_instruction_t raw = { 0x2000000001ff1b11ull };
    CHECK(xendiza_decoded_instruction_operand(raw, 0) == XENDIZA_OPERAND_INVALID);

    return failures == 0 ? 0 : 1;
}
