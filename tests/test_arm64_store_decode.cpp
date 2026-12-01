#include <cassert>
#include <cstdint>
#include <cstring>
#include "common/arm64_store_decode.h"

namespace {
constexpr std::uint64_t Esr(std::uint64_t bytes) {
    unsigned sas = 0;
    while ((std::uint64_t{1} << sas) != bytes) {
        ++sas;
    }
    return (1ull << 24) | (1ull << 6) | (std::uint64_t{sas} << 22);
}
} // namespace

int main() {
    using Common::Arm64::ScalarStoreSize;

    // The ESR parser walks other records, finds the ESR payload and rejects malformed tails.
    struct Header { std::uint32_t magic, size; };
    alignas(16) unsigned char context[64]{};
    const Header other{0x12345678, 16};
    const Header esr_header{0x45535201, 16};
    const std::uint64_t write_esr = Esr(4);
    std::memcpy(context, &other, sizeof(other));
    std::memcpy(context + 16, &esr_header, sizeof(esr_header));
    std::memcpy(context + 24, &write_esr, sizeof(write_esr));
    assert(Common::Arm64::FindEsrContext(context, sizeof(context)) == write_esr);
    assert(Common::Arm64::FindEsrContext(context, 20) == 0);
    const Header bad_size{0x12345678, 7};
    std::memcpy(context, &bad_size, sizeof(bad_size));
    assert(Common::Arm64::FindEsrContext(context, sizeof(context)) == 0);
    const Header truncated_esr{0x45535201, 8};
    std::memcpy(context, &truncated_esr, sizeof(truncated_esr));
    assert(Common::Arm64::FindEsrContext(context, sizeof(context)) == 0);

    // STR unsigned-immediate: integer byte/half/word/doubleword and scalar FP S/D.
    assert(ScalarStoreSize(0x39000c20, Esr(1)) == 1); // STRB W0, [X1, #3]
    assert(ScalarStoreSize(0x79000862, Esr(2)) == 2); // STRH W2, [X3, #4]
    assert(ScalarStoreSize(0xb90008a4, Esr(4)) == 4); // STR W4, [X5, #8]
    assert(ScalarStoreSize(0xf90008e6, Esr(8)) == 8); // STR X6, [X7, #16]
    assert(ScalarStoreSize(0xbd000d28, Esr(4)) == 4); // STR S8, [X9, #12]
    assert(ScalarStoreSize(0xfd00096a, Esr(8)) == 8); // STR D10, [X11, #16]

    // STUR unscaled immediate.
    assert(ScalarStoreSize(0x381fd020, Esr(1)) == 1); // STURB
    assert(ScalarStoreSize(0x781fc062, Esr(2)) == 2); // STURH
    assert(ScalarStoreSize(0xb81f80a4, Esr(4)) == 4); // STUR W
    assert(ScalarStoreSize(0xf81f00e6, Esr(8)) == 8); // STUR X
    assert(ScalarStoreSize(0xbc1f4128, Esr(4)) == 4); // STUR S
    assert(ScalarStoreSize(0xfc1f016a, Esr(8)) == 8); // STUR D

    // A conservative fallback for any unsupported or ambiguous store class.
    assert(ScalarStoreSize(0x3d8005ac, Esr(8)) == 0); // STR Q
    assert(ScalarStoreSize(0x3c9f01ac, Esr(8)) == 0); // STUR Q
    assert(ScalarStoreSize(0xa9000440, Esr(8)) == 0); // STP
    assert(ScalarStoreSize(0x880c7dcd, Esr(4)) == 0); // STXR
    assert(ScalarStoreSize(0xc89ffc41, Esr(8)) == 0); // STLR
    assert(ScalarStoreSize(0xb8004c20, Esr(4)) == 0); // STR pre-index
    assert(ScalarStoreSize(0xb8004462, Esr(4)) == 0); // STR post-index
    assert(ScalarStoreSize(0xb80048e6, Esr(4)) == 0); // STTR
    assert(ScalarStoreSize(0xb9400820, Esr(4)) == 0); // LDR (same family, read fault)

    // Missing validity/write bits and an ESR/opcode size disagreement are unknown.
    assert(ScalarStoreSize(0xb90008a4, Esr(4) & ~(1ull << 24)) == 0);
    assert(ScalarStoreSize(0xb90008a4, Esr(4) & ~(1ull << 6)) == 0);
    assert(ScalarStoreSize(0xb90008a4, Esr(8)) == 0);

    // Effective-address decoding is constrained to the immediate forms above.
    std::uint64_t regs[31]{};
    regs[5] = 0x100000;
    std::uint64_t address{};
    assert(Common::Arm64::ScalarStoreAddress(0xb90008a4, 4, regs, 0x200000, address));
    assert(address == 0x100008); // STR W4, [X5, #8]
    assert(Common::Arm64::ScalarStoreAddress(0xb81f80a4, 4, regs, 0x200000, address));
    assert(address == 0x0ffff8); // STUR W4, [X5, #-8]
    assert(!Common::Arm64::ScalarStoreAddress(0xa9000440, 8, regs, 0x200000, address)); // STP
    // Rn=31 selects SP for the base register.
    assert(Common::Arm64::ScalarStoreAddress(0xf90003ff, 8, regs, 0x200000, address));
    assert(address == 0x200000);
}
