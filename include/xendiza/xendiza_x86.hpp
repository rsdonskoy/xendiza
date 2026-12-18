#ifndef XENDIZA_X86_HPP
#define XENDIZA_X86_HPP

#include "detail/xendiza_common.hpp"

#include <gsl/span>

namespace xendiza::detail {

struct X86Traits {
    static auto Disasm(gsl::span<const uint8_t> buffer) noexcept -> DecodedInstruction;
};

} // namespace xendiza::detail

#endif // XENDIZA_X86_HPP
