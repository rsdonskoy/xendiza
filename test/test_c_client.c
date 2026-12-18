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

_Static_assert(sizeof(xendiza_decoded_instruction_t) == 8,
    "the C token must remain one 64-bit word");
_Static_assert(XENDIZA_DECODED_LENGTH_SHIFT == 0, "length field shift");
_Static_assert(XENDIZA_DECODED_ISA_SHIFT == 8, "ISA field shift");
_Static_assert(XENDIZA_DECODED_OPCODE_SHIFT == 16, "instruction code shift");
_Static_assert(XENDIZA_DECODED_OPERAND_SHIFT == 32, "first operand shift");
_Static_assert(XENDIZA_DECODED_OPERAND_COUNT_SHIFT == 62, "count shift");
_Static_assert(XENDIZA_MAX_OPERANDS == 3, "three operand slots");

int main(void)
{
    /* Hand-computed golden words, independent of the generated registries. */
    const uint8_t nop[] = { 0x90 };
    const xendiza_decoded_instruction_t w64 = xendiza_disasm64(nop, 1);
    const xendiza_decoded_instruction_t w32 = xendiza_disasm32(nop, 1);
    CHECK(w64.value == 0x0000000001ad6f01ull);
    CHECK(w32.value == 0x0000000001ad6f01ull);
    CHECK(xendiza_decoded_instruction_length(w64) == 1);
    CHECK(xendiza_decoded_instruction_valid(w64));
    CHECK(xendiza_decoded_instruction_is_full(w64));
    CHECK(xendiza_decoded_instruction_error(w64) == XENDIZA_ERROR_OK);
    CHECK(xendiza_decoded_instruction_isa(w64) == XENDIZA_ISA_I86);
    CHECK(xendiza_decoded_instruction_opcode(w64) == XENDIZA_INSTRUCTION_NOP);
    CHECK(xendiza_decoded_instruction_id(w64) == 0x1adull);
    CHECK(xendiza_decoded_instruction_operand_count(w64) == 0);
    CHECK(xendiza_decoded_instruction_operand(w64, 0) == XENDIZA_OPERAND_INVALID);

    /* Compact families return a valid ISA-only tier. */
    const uint8_t vzero[] = { 0xc5, 0xf8, 0x77 };
    const xendiza_decoded_instruction_t vz = xendiza_disasm64(vzero, 3);
    CHECK(vz.value == 0x0000000000000a03ull);
    CHECK(xendiza_decoded_instruction_valid(vz));
    CHECK(!xendiza_decoded_instruction_is_full(vz));
    CHECK(xendiza_decoded_instruction_is_isa_only(vz));
    CHECK(xendiza_decoded_instruction_isa(vz) == XENDIZA_ISA_AVX);
    CHECK(xendiza_decoded_instruction_opcode(vz) == XENDIZA_INSTRUCTION_NONE);
    CHECK(xendiza_decoded_instruction_id(vz) == 0);
    CHECK(xendiza_decoded_instruction_operand_count(vz) == 0);
    CHECK(xendiza_decoded_instruction_operand(vz, 0) == XENDIZA_OPERAND_INVALID);

    /* Two IMUL forms share a code but differ in composite identity. */
    const uint8_t imul2[] = { 0xf7, 0xea };
    const uint8_t imul3[] = { 0x6b, 0xd2, 0x7f };
    const xendiza_decoded_instruction_t i2 = xendiza_disasm64(imul2, 2);
    const xendiza_decoded_instruction_t i3 = xendiza_disasm64(imul3, 3);
    CHECK(i2.value == 0x4000000f00f96f02ull);
    CHECK(i3.value == 0xc2303c0c00f96903ull);
    CHECK(xendiza_decoded_instruction_opcode(i2)
        == xendiza_decoded_instruction_opcode(i3));
    CHECK(xendiza_decoded_instruction_opcode(i2) == XENDIZA_INSTRUCTION_IMUL);
    CHECK(xendiza_decoded_instruction_id(i2) != xendiza_decoded_instruction_id(i3));
    CHECK(xendiza_decoded_instruction_operand_count(i2) == 1);
    CHECK(xendiza_decoded_instruction_operand(i2, 0)
        == XENDIZA_OPERAND_GPR16_32_64_MODRM_RM_32);
    CHECK(xendiza_decoded_instruction_operand(i2, 1) == XENDIZA_OPERAND_INVALID);
    CHECK(xendiza_decoded_instruction_operand_count(i3) == 3);
    CHECK(xendiza_decoded_instruction_operand(i3, 0)
        == XENDIZA_OPERAND_GPR16_32_64_MODRM_REG_32);
    CHECK(xendiza_decoded_instruction_operand(i3, 1)
        == XENDIZA_OPERAND_GPR16_32_64_MODRM_RM_32);
    CHECK(xendiza_decoded_instruction_operand(i3, 2) == XENDIZA_OPERAND_IMM_SIMM8_8);

    /* Maximum representable fields and out-of-range operand indices. */
    const xendiza_decoded_instruction_t maximum = { 0xffffffffffffff0full };
    CHECK(xendiza_decoded_instruction_length(maximum) == 15);
    CHECK(xendiza_decoded_instruction_isa(maximum) == (xendiza_isa_id_t)0xff);
    CHECK(xendiza_decoded_instruction_opcode(maximum) == (xendiza_instruction_id_t)0xffff);
    CHECK(xendiza_decoded_instruction_id(maximum) == 0xffffffffffffull);
    CHECK(xendiza_decoded_instruction_operand_count(maximum) == 3);
    CHECK(xendiza_decoded_instruction_operand(maximum, 0) == (xendiza_operand_id_t)0x3ff);
    CHECK(xendiza_decoded_instruction_operand(maximum, 1) == (xendiza_operand_id_t)0x3ff);
    CHECK(xendiza_decoded_instruction_operand(maximum, 2) == (xendiza_operand_id_t)0x3ff);
    CHECK(xendiza_decoded_instruction_operand(maximum, 3) == XENDIZA_OPERAND_INVALID);
    CHECK(xendiza_decoded_instruction_operand(maximum, 256) == XENDIZA_OPERAND_INVALID);

    /* Inactive slots report invalid even when stale payload bits are nonzero. */
    {
        const xendiza_decoded_instruction_t inactive =
            { (1ull << 62) | (0x3ffull << 42) | (0x2ull << 32)
              | ((uint64_t)0x1ad << 16) | 1ull };
        CHECK(xendiza_decoded_instruction_operand_count(inactive) == 1);
        CHECK(xendiza_decoded_instruction_operand(inactive, 0)
            == (xendiza_operand_id_t)2);
        CHECK(xendiza_decoded_instruction_operand(inactive, 1) == XENDIZA_OPERAND_INVALID);
        CHECK(xendiza_decoded_instruction_operand(inactive, 2) == XENDIZA_OPERAND_INVALID);
    }

    /* Failure words: zero-length, code in bits 8..15, no exposed metadata. */
    const xendiza_decoded_instruction_t err = { 0xe100ull };
    CHECK(xendiza_decoded_instruction_length(err) == 0);
    CHECK(!xendiza_decoded_instruction_valid(err));
    CHECK(!xendiza_decoded_instruction_is_full(err));
    CHECK(!xendiza_decoded_instruction_is_isa_only(err));
    CHECK(xendiza_decoded_instruction_error(err) == XENDIZA_ERROR_INSUFFICIENT_BUFFER);
    CHECK(xendiza_decoded_instruction_isa(err) == XENDIZA_ISA_NONE);
    CHECK(xendiza_decoded_instruction_opcode(err) == XENDIZA_INSTRUCTION_NONE);
    CHECK(xendiza_decoded_instruction_id(err) == 0ull);
    CHECK(xendiza_decoded_instruction_operand_count(err) == 0u);
    CHECK(xendiza_decoded_instruction_operand(err, 0) == XENDIZA_OPERAND_INVALID);

    const xendiza_decoded_instruction_t zero = { 0 };
    CHECK(xendiza_decoded_instruction_error(zero) == XENDIZA_ERROR_UNKNOWN);
    CHECK(xendiza_decoded_instruction_operand(zero, 0) == XENDIZA_OPERAND_INVALID);
    CHECK(xendiza_decoded_instruction_error((xendiza_decoded_instruction_t){0xe200ull})
        == XENDIZA_ERROR_UNDEFINED_INSTRUCTION);

    /* Null and zero-length buffers are INSUFFICIENT_BUFFER, never dereferenced. */
    const xendiza_decoded_instruction_t empty = xendiza_disasm64(nop, 0);
    CHECK(empty.value == 0xe100ull);
    CHECK(xendiza_disasm32(NULL, 0).value == 0xe100ull);
    CHECK(xendiza_disasm64(NULL, 1).value == 0xe100ull);
    CHECK(xendiza_disasm32(NULL, 1024).value == 0xe100ull);

    /* Mixed-tier scan advances by length and inspects operands only when full. */
    {
        const uint8_t stream[] = { 0x90, 0xc5, 0xf8, 0x77 };
        size_t offset = 0;
        int steps = 0;
        while (offset < sizeof(stream)) {
            const xendiza_decoded_instruction_t w =
                xendiza_disasm64(stream + offset, sizeof(stream) - offset);
            const uint8_t length = xendiza_decoded_instruction_length(w);
            CHECK(xendiza_decoded_instruction_valid(w));
            if (length == 0) break;
            if (xendiza_decoded_instruction_is_full(w)) {
                (void)xendiza_decoded_instruction_operand_count(w);
                (void)xendiza_decoded_instruction_operand(w, 0);
                CHECK(steps == 0 && length == 1);
            } else {
                CHECK(steps == 1 && length == 3);
                CHECK(xendiza_decoded_instruction_isa(w) == XENDIZA_ISA_AVX);
                CHECK(xendiza_decoded_instruction_operand_count(w) == 0);
            }
            offset += length;
            ++steps;
        }
        CHECK(offset == sizeof(stream));
        CHECK(steps == 2);
    }

    return failures == 0 ? 0 : 1;
}
