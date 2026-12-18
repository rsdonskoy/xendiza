// Reverse of test_public_api.cpp. Parse the public header before any SDK headers.
#include <xendiza/xendiza.hpp>
#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <gsl/span>
#include <string>
#include <vector>

#include <xendiza/xendiza_c.h>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {

static_assert(static_cast<uint16_t>(xendiza::InstructionId::IN_) == 250);
static_assert(static_cast<uint16_t>(xendiza::InstructionId::OUT_) == 434);

constexpr uint64_t kInsufficient = 0xE100ull;
constexpr uint64_t kUndefined = 0xE200ull;

uint64_t decode_word(const uint8_t* bytes, std::size_t size, int mode)
{
    return mode == 32 ? xendiza_disasm32(bytes, size).value
                      : xendiza_disasm64(bytes, size).value;
}

uint64_t decode_word_cpp(const uint8_t* bytes, std::size_t size, int mode)
{
    const auto bytes_span = gsl::span<const uint8_t>(bytes, size);
    const auto byte_span = gsl::span<const std::byte>(
        reinterpret_cast<const std::byte*>(bytes), size);
    const auto result = mode == 32 ? xendiza::Disasm<32>(bytes_span)
                                   : xendiza::Disasm<64>(bytes_span);
    const auto byte_result = mode == 32 ? xendiza::Disasm<32>(byte_span)
                                        : xendiza::Disasm<64>(byte_span);
    EXPECT_EQ(result.value, byte_result.value);
    return result.value;
}

void expect_error(const std::vector<uint8_t>& bytes, int mode, uint64_t expected,
    const std::string& label)
{
    SCOPED_TRACE(label + (mode == 32 ? " [32]" : " [64]"));
    EXPECT_EQ(decode_word(bytes.data(), bytes.size(), mode), expected);
    EXPECT_EQ(decode_word_cpp(bytes.data(), bytes.size(), mode), expected);
}

TEST(DescriptorContract, DebugRegisterExtensionIsIndependentOfGprAndCr)
{
    for (uint8_t op : {0x21, 0x23}) {
        for (unsigned reg = 0; reg < 8; ++reg) {
            const auto m = static_cast<uint8_t>(0xc0 | (reg << 3));
            const uint8_t plain[] = {0x0f, op, m};
            const uint8_t extended[] = {0x41, 0x0f, op, m};
            const auto word = decode_word(plain, 3, 64);
            EXPECT_EQ(word & 0xff, 3u);
            EXPECT_EQ(decode_word_cpp(plain, 3, 64), word);
            EXPECT_EQ(decode_word(extended, 4, 64), word + 1);
            EXPECT_EQ(decode_word_cpp(extended, 4, 64), word + 1);
            expect_error({0x44, 0x0f, op, m}, 64, kUndefined, "DR8..DR15");
        }
    }
    const uint8_t cr8[] = {0x44, 0x0f, 0x20, 0xc0};
    EXPECT_EQ(decode_word(cr8, 4, 64) & 0xff, 4u);
    EXPECT_EQ(decode_word_cpp(cr8, 4, 64), decode_word(cr8, 4, 64));
}

TEST(DescriptorContract, MvexSssDependsOnTheDefinition)
{
    expect_error({0x62, 0xf2, 0x79, 0x18, 0x18, 0x40, 0x00}, 64, kUndefined, "VBROADCASTSS");
    expect_error({0x62, 0xf2, 0x49, 0x28, 0x36, 0xc0}, 64, kUndefined, "VPERMD");
    const uint8_t valid[] = {0x62, 0xf2, 0x79, 0x08, 0x18, 0x40, 0x00};
    EXPECT_EQ(decode_word(valid, sizeof valid, 64), 0x7407u);
    EXPECT_EQ(decode_word_cpp(valid, sizeof valid, 64), 0x7407u);
}

TEST(DescriptorContract, InvalidVectorMapPrecedesMissingOpcode)
{
    for (int mode : {32, 64}) {
        expect_error({0xc4, 0xe4}, mode, kInsufficient, "partial VEX3");
        expect_error({0x8f, 0xff}, mode, kInsufficient, "partial XOP");
        for (unsigned padding : {0u, 11u, 12u}) {
            for (auto prefix : {std::vector<uint8_t>{0xc4, 0xe1, 0x78},
                                std::vector<uint8_t>{0x8f, 0xe8, 0x00}}) {
                const bool vex = prefix[0] == 0xc4;
                prefix.insert(prefix.begin(), padding, 0x2e);
                expect_error(prefix, mode, padding == 12 ? kUndefined : kInsufficient,
                             "valid map without opcode");
                prefix[padding + 1] = vex ? 0xe4 : 0xff;
                expect_error(prefix, mode, kUndefined, "invalid map without opcode");
            }
        }
    }
}

TEST(DescriptorContract, MissingEncodingFieldsAreInsufficient)
{
    const std::vector<std::pair<std::string, std::vector<uint8_t>>> cases = {
        {"prefix only (66)", {0x66}},
        {"0F missing second opcode byte", {0x0f}},
        {"0F 38 missing third opcode byte", {0x0f, 0x38}},
        {"0F 3A missing third opcode byte", {0x0f, 0x3a}},
        {"C5 missing prefix/opcode", {0xc5}},
        {"C5 F8 missing opcode", {0xc5, 0xf8}},
        {"MOV missing ModR/M", {0x89}},
        {"IMUL group missing ModR/M", {0xf7}},
        {"BT missing ModR/M", {0x0f, 0xa3}},
        {"MOV missing SIB", {0x8b, 0x04}},
        {"MOV SIB+disp8 missing displacement", {0x8b, 0x44, 0x24}},
        {"mod=01 missing disp8", {0x8b, 0x45}},
        {"MOV EAX missing imm32 byte 1", {0xb8}},
        {"MOV EAX missing imm32 byte 4", {0xb8, 0x01, 0x02, 0x03}},
        {"IMUL missing imm8", {0x6b, 0xc0}},
        {"3DNow! missing suffix", {0x0f, 0x0f, 0xc0}},
        {"MOV moffs missing displacement", {0xa1}},
        {"MOV moffs short displacement", {0xa1, 0x00, 0x00}},
    };
    for (int mode : {32, 64}) {
        for (const auto& [label, bytes] : cases) {
            expect_error(bytes, mode, kInsufficient, label);
        }
    }
    const std::vector<std::pair<std::string, std::vector<uint8_t>>> evex_cases = {
        {"62 missing EVEX tail", {0x62}},
        {"62 F1 missing EVEX tail", {0x62, 0xf1}},
        {"62 F1 7C missing p3", {0x62, 0xf1, 0x7c}},
        {"62 F1 7C 40 missing opcode", {0x62, 0xf1, 0x7c, 0x40}},
    };
    for (const auto& [label, bytes] : evex_cases) {
        expect_error(bytes, 64, kInsufficient, label);
    }
}

TEST(DescriptorContract, MissingSibPrecedesLengthOverflow)
{
    for (int mode : {32, 64}) {
        for (uint8_t modrm : {0x44, 0x84}) {
            std::vector<uint8_t> bytes(12, 0x66);
            bytes.insert(bytes.end(), {0x8b, modrm});
            expect_error(bytes, mode, kInsufficient, "SIB missing at byte 15");
            bytes.push_back(0x24);
            expect_error(bytes, mode, kUndefined, "displacement beyond byte 15");
        }
    }
}

TEST(DescriptorContract, CompleteRepresentativeEndingsAreAccepted)
{
    struct Case {
        std::string label;
        std::vector<uint8_t> bytes;
        uint8_t expected_length;
    };
    const std::vector<Case> cases = {
        {"3DNow! with suffix", {0x0f, 0x0f, 0xc0, 0xbf}, 4},
        {"MOV SIB", {0x8b, 0x04, 0x24}, 3},
        {"MOV SIB+disp8", {0x8b, 0x44, 0x24, 0x00}, 4},
        {"MOV EAX imm32", {0xb8, 0x78, 0x56, 0x34, 0x12}, 5},
        {"IMUL r/m,imm8", {0x6b, 0xc0, 0x7f}, 3},
    };
    for (int mode : {32, 64}) {
        for (const auto& item : cases) {
            SCOPED_TRACE(item.label + (mode == 32 ? " [32]" : " [64]"));
            const uint64_t c = decode_word(item.bytes.data(), item.bytes.size(), mode);
            EXPECT_EQ(c, decode_word_cpp(item.bytes.data(), item.bytes.size(), mode));
            EXPECT_EQ(static_cast<uint8_t>(c & 0xffu), item.expected_length);
            EXPECT_NE(static_cast<uint8_t>((c >> 8) & 0xffu), 0u);
        }
    }
    {
        const std::vector<uint8_t> evex = {0x62, 0xf1, 0x7c, 0x40, 0x58, 0xc0};
        const uint64_t c = decode_word(evex.data(), evex.size(), 64);
        EXPECT_EQ(c, decode_word_cpp(evex.data(), evex.size(), 64));
        EXPECT_EQ(static_cast<uint8_t>(c & 0xffu), 6);
        EXPECT_NE(static_cast<uint8_t>((c >> 8) & 0xffu), 0u);
    }
}

TEST(DescriptorContract, PrefixBudgetIsSeparateFromInputLength)
{
    std::vector<uint8_t> fourteen(14, 0x66);
    auto expect_prefix_case = [&](const std::vector<uint8_t>& bytes, uint64_t expected,
                                  const std::string& label) {
        for (int mode : {32, 64}) {
            SCOPED_TRACE(label + (mode == 32 ? " [32]" : " [64]"));
            EXPECT_EQ(decode_word(bytes.data(), bytes.size(), mode), expected);
            EXPECT_EQ(decode_word_cpp(bytes.data(), bytes.size(), mode), expected);
        }
    };

    auto complete = fourteen;
    complete.push_back(0x90);
    expect_prefix_case(complete,
        15u | (static_cast<uint64_t>(xendiza::IsaId::I86) << 8)
            | (static_cast<uint64_t>(xendiza::InstructionId::NOP) << 16),
        "14 prefixes plus NOP");

    expect_prefix_case(fourteen, kInsufficient, "14 prefixes without opcode");

    auto fifteen = fourteen;
    fifteen.push_back(0x66);
    expect_prefix_case(fifteen, kUndefined, "15 prefixes only");

    auto fifteen_nop = fifteen;
    fifteen_nop.push_back(0x90);
    expect_prefix_case(fifteen_nop, kUndefined, "15 prefixes plus NOP");

    std::vector<uint8_t> two_hundred_fifty_six(256, 0x66);
    expect_prefix_case(two_hundred_fifty_six, kUndefined, "256 prefixes");
    auto two_hundred_fifty_seven = two_hundred_fifty_six;
    two_hundred_fifty_seven.push_back(0x90);
    expect_prefix_case(two_hundred_fifty_seven, kUndefined, "256 prefixes plus NOP");
}

TEST(DescriptorContract, MissingSelectorsDoNotFallThroughAsUndefined)
{
    const std::vector<uint8_t> trunc = {0x62, 0xf1, 0x7c, 0x40, 0x58};
    EXPECT_EQ(decode_word(trunc.data(), trunc.size(), 64), kInsufficient);
    EXPECT_EQ(decode_word_cpp(trunc.data(), trunc.size(), 64), kInsufficient);
}

struct ProbedPayload {
    const char* name;
    std::vector<uint8_t> bytes;
    bool full;
    uint8_t length;
    bool long_only = false;
};

std::vector<ProbedPayload> representative_payloads()
{
    std::vector<ProbedPayload> payloads = {
        {"NOP", {0x90}, true, 1},
        {"66 NOP", {0x66, 0x90}, true, 2},
        {"IMUL r32", {0xf7, 0xea}, true, 2},
        {"IMUL r32,r/m,imm8", {0x6b, 0xd2, 0x7f}, true, 3},
        {"BT", {0x0f, 0xa3, 0xca}, false, 3},
        {"MOV SIB", {0x8b, 0x04, 0x24}, true, 3},
        {"MOV SIB+disp8", {0x8b, 0x44, 0x24, 0x00}, true, 4},
        {"MOV imm32", {0xb8, 0x78, 0x56, 0x34, 0x12}, true, 5},
        {"PUSH imm32", {0x68, 0x12, 0x34, 0x56, 0x78}, true, 5},
        {"3DNow! suffix", {0x0f, 0x0f, 0xc0, 0xbf}, false, 4},
        {"VZEROUPPER", {0xc5, 0xf8, 0x77}, false, 3},
        {"EVEX", {0x62, 0xf1, 0x7c, 0x40, 0x58, 0xc0}, false, 6, true},
    };
    std::vector<uint8_t> long_nop(14, 0x66);
    long_nop.push_back(0x90);
    payloads.push_back({"14 prefixes plus NOP", long_nop, true, 15});
    return payloads;
}

#ifdef _WIN32
class GuardedRegion {
public:
    GuardedRegion()
    {
        SYSTEM_INFO info{};
        GetSystemInfo(&info);
        page_size_ = info.dwPageSize;
        base_ = static_cast<uint8_t*>(VirtualAlloc(
            nullptr, page_size_ * 3, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        EXPECT_NE(base_, nullptr);
        if (base_ != nullptr) {
            DWORD previous = 0;
            EXPECT_NE(VirtualProtect(
                base_ + page_size_ * 2, page_size_, PAGE_NOACCESS, &previous), 0);
        }
    }

    ~GuardedRegion()
    {
        if (base_ != nullptr) {
            VirtualFree(base_, 0, MEM_RELEASE);
        }
    }

    GuardedRegion(const GuardedRegion&) = delete;
    GuardedRegion& operator=(const GuardedRegion&) = delete;

    [[nodiscard]] uint8_t* readable_end() const
    {
        return base_ == nullptr ? nullptr : base_ + page_size_ * 2;
    }

private:
    uint8_t* base_ = nullptr;
    std::size_t page_size_ = 0;
};

void run_guarded_payloads(int mode)
{
    GuardedRegion region;
    ASSERT_NE(region.readable_end(), nullptr);

    for (const auto& payload : representative_payloads()) {
        if (payload.long_only && mode != 64) {
            continue;
        }
        ASSERT_LE(payload.length, 15u);
        ASSERT_EQ(payload.bytes.size(), payload.length);

        for (std::size_t available = 0; available <= payload.bytes.size(); ++available) {
            uint8_t* const pointer = region.readable_end() - available;
            if (available != 0) {
                std::memcpy(pointer, payload.bytes.data(), available);
            }
            SCOPED_TRACE(std::string(payload.name)
                + " available=" + std::to_string(available)
                + (mode == 32 ? " [32]" : " [64]"));

            const uint64_t c = decode_word(pointer, available, mode);
            const uint64_t cpp = decode_word_cpp(pointer, available, mode);
            EXPECT_EQ(c, cpp);
            if (available < payload.bytes.size()) {
                EXPECT_EQ(c, kInsufficient);
            } else {
                EXPECT_NE(static_cast<uint8_t>(c & 0xffu), 0u);
                EXPECT_EQ(static_cast<uint8_t>(c & 0xffu), payload.length);
                EXPECT_EQ(xendiza::DecodedInstruction{c}.is_full(), payload.full);
                EXPECT_EQ(c, decode_word(payload.bytes.data(), payload.bytes.size(), mode));
                EXPECT_EQ(c, decode_word_cpp(payload.bytes.data(),
                    payload.bytes.size(), mode));
            }
        }

        const uint64_t expected = decode_word(
            payload.bytes.data(), payload.bytes.size(), mode);
        for (const std::size_t claimed : {std::size_t{256}, std::size_t{4096}}) {
            SCOPED_TRACE(std::string(payload.name) + " claimed="
                + std::to_string(claimed) + (mode == 32 ? " [32]" : " [64]"));
            // A real long buffer ends at the guard page; the decoder must not
            // read past its claimed size.
            uint8_t* const long_buffer = region.readable_end() - claimed;
            std::memset(long_buffer, 0, claimed);
            std::memcpy(long_buffer, payload.bytes.data(), payload.bytes.size());
            EXPECT_EQ(decode_word(long_buffer, claimed, mode), expected);
            EXPECT_EQ(decode_word_cpp(long_buffer, claimed, mode), expected);

            // Exactly fifteen readable bytes before the guard page.  Reads
            // beyond byte 15 would cross into PAGE_NOACCESS even though the
            // caller advertises a larger buffer.
            uint8_t* const budget_buffer = region.readable_end() - 15;
            std::memset(budget_buffer, 0, 15);
            std::memcpy(budget_buffer, payload.bytes.data(), payload.bytes.size());
            EXPECT_EQ(decode_word(budget_buffer, claimed, mode), expected);
            EXPECT_EQ(decode_word_cpp(budget_buffer, claimed, mode), expected);
        }
    }

    {
        std::vector<uint8_t> prefixes(14, 0x66);
        prefixes.push_back(0x90);
        uint8_t* const pointer = region.readable_end() - prefixes.size();
        std::memcpy(pointer, prefixes.data(), prefixes.size());
        EXPECT_EQ(static_cast<uint8_t>(decode_word(pointer, 4096, mode) & 0xffu), 15u);
        EXPECT_EQ(decode_word_cpp(pointer, 4096, mode), decode_word(pointer, 4096, mode));
    }
    {
        std::vector<uint8_t> prefixes(15, 0x66);
        uint8_t* const pointer = region.readable_end() - prefixes.size();
        std::memcpy(pointer, prefixes.data(), prefixes.size());
        EXPECT_EQ(decode_word(pointer, 4096, mode), kUndefined);
        EXPECT_EQ(decode_word_cpp(pointer, 4096, mode), kUndefined);
    }
}
#endif

TEST(DescriptorContract, GuardedBoundaryReadsNoBytePastInputOrBudget)
{
#ifndef _WIN32
    GTEST_SKIP() << "Windows guard pages required";
#else
    run_guarded_payloads(32);
    run_guarded_payloads(64);
#endif
}

} // namespace
