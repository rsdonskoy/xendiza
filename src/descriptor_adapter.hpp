#ifndef XENDIZA_DESCRIPTOR_ADAPTER_HPP
#define XENDIZA_DESCRIPTOR_ADAPTER_HPP

#include <xendiza/detail/xendiza_common.hpp>

#include <cstddef>
#include <cstdint>

namespace xendiza::detail {

// Private bridge to the checked-in generated resolver.  The generated header
// is deliberately kept outside the public include tree.
auto decode_descriptor(const uint8_t* bytes, std::size_t size, uint8_t mode) noexcept
    -> DecodedInstruction;

} // namespace xendiza::detail

#endif // XENDIZA_DESCRIPTOR_ADAPTER_HPP
