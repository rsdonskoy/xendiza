#include "descriptor_adapter.hpp"

#include <xendiza/xendiza.hpp>
#include <xendiza/xendiza_c.h>

namespace xendiza::detail {

auto X86Traits::Disasm(gsl::span<const uint8_t> buffer) noexcept -> DecodedInstruction
{
    return decode_descriptor(buffer.data(), buffer.size(), 32);
}

auto X64Traits::Disasm(gsl::span<const uint8_t> buffer) noexcept -> DecodedInstruction
{
    return decode_descriptor(buffer.data(), buffer.size(), 64);
}

} // namespace xendiza::detail

extern "C" xendiza_decoded_instruction_t xendiza_disasm64(const uint8_t* buffer, size_t size)
{
    return xendiza_decoded_instruction_t{
        xendiza::detail::decode_descriptor(buffer, size, 64).value};
}

extern "C" xendiza_decoded_instruction_t xendiza_disasm32(const uint8_t* buffer, size_t size)
{
    return xendiza_decoded_instruction_t{
        xendiza::detail::decode_descriptor(buffer, size, 32).value};
}
