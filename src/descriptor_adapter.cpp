#include "descriptor_adapter.hpp"
#include "generated/zydis/descriptor_resolver.hpp"

namespace xendiza::detail {

auto decode_descriptor(const uint8_t* bytes, std::size_t size, uint8_t mode) noexcept
    -> DecodedInstruction
{
    if (bytes == nullptr || size == 0) {
        return DecodedInstruction{
            uint64_t{static_cast<uint8_t>(ErrorCode::INSUFFICIENT_BUFFER)}
                << kDecodedIsaShift};
    }
    uint64_t word = zydis_descriptor::resolve(bytes, size, mode);
    if ((word & kDecodedLengthMask) == 0
        && ((word >> kDecodedIsaShift) & kDecodedIsaMask)
            == static_cast<uint8_t>(
                zydis_descriptor::ErrorCode::kUnsupportedProfile)) {
        // The public contract only exposes the E0..E2 failure classes.
        word = uint64_t{static_cast<uint8_t>(ErrorCode::UNDEFINED_INSTRUCTION)}
            << kDecodedIsaShift;
    }
    return DecodedInstruction{word};
}

} // namespace xendiza::detail
