#include <xendiza/xendiza_c.h>
#include <xendiza/xendiza.hpp>

namespace {

auto MakeErrorResult(const xendiza::ErrorCode errcode) noexcept -> xendiza_decoded_instruction_t
{
	xendiza_decoded_instruction_t result{};
	result.value = static_cast<uint64_t>(static_cast<uint8_t>(errcode))
		<< xendiza::kDecodedOpcodeShift;
	return result;
}

} // namespace

extern "C" auto xendiza_disasm64(const uint8_t* buffer, const size_t size) -> xendiza_decoded_instruction_t
{
	if (buffer == nullptr && size != 0) {
		return MakeErrorResult(xendiza::ErrorCode::INSUFFICIENT_BUFFER);
	}

	const auto span = gsl::span(buffer, size);
	return { xendiza::Disasm<64>(span).value };
}

extern "C" auto xendiza_disasm32(const uint8_t* buffer, const size_t size) -> xendiza_decoded_instruction_t
{
	if (buffer == nullptr && size != 0) {
		return MakeErrorResult(xendiza::ErrorCode::INSUFFICIENT_BUFFER);
	}

	const auto span = gsl::span(buffer, size);
	return { xendiza::Disasm<32>(span).value };
}
