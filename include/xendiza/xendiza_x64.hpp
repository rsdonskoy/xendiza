#ifndef XENDIZA_X64_HPP
#define XENDIZA_X64_HPP

#include "detail/xendiza_common.hpp"

#include <gsl/span>

namespace xendiza::detail {

struct X64Traits {
    static auto Disasm(gsl::span<const uint8_t> buffer) noexcept -> DecodedInstruction;
};

} // namespace xendiza::detail

#endif // XENDIZA_X64_HPP
