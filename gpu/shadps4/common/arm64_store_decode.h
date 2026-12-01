// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace Common::Arm64 {

/// Extracts the Linux arm64 ESR signal-context record. Context records have an 8-byte
/// header and 16-byte-aligned sizes; malformed/truncated records are rejected.
inline std::uint64_t FindEsrContext(const void* reserved, std::size_t reserved_size) noexcept {
    struct ContextHeader {
        std::uint32_t magic, size;
    };
    constexpr std::uint32_t EsrMagic = 0x45535201;
    constexpr std::size_t ContextAlignment = 16;
    if (!reserved) {
        return 0;
    }
    const auto* bytes = static_cast<const unsigned char*>(reserved);
    for (std::size_t offset = 0; offset + sizeof(ContextHeader) <= reserved_size;) {
        ContextHeader header{};
        std::memcpy(&header, bytes + offset, sizeof(header));
        if (header.magic == 0 && header.size == 0) {
            break;
        }
        const std::size_t remaining = reserved_size - offset;
        if (header.size < sizeof(ContextHeader) || header.size > remaining ||
            (header.size % ContextAlignment) != 0) {
            break;
        }
        if (header.magic == EsrMagic) {
            if (header.size < sizeof(ContextHeader) + sizeof(std::uint64_t)) {
                break;
            }
            std::uint64_t esr{};
            std::memcpy(&esr, bytes + offset + sizeof(ContextHeader), sizeof(esr));
            return esr;
        }
        offset += header.size;
    }
    return 0;
}

/// Returns the access width for a scalar STR (unsigned immediate) or STUR (unscaled
/// immediate) instruction when the Linux ARM64 data-abort syndrome describes the same
/// write. Unknown, vector-Q, paired, atomic, writeback and unprivileged stores return 0.
///
/// This deliberately recognizes a very small instruction subset: it is used while handling
/// a synchronous page fault, where an overly broad decode could incorrectly discard a GPU
/// readback that only partially overlaps a CPU store.
constexpr std::uint64_t ScalarStoreSize(std::uint32_t instruction,
                                        std::uint64_t esr) noexcept {
    constexpr std::uint64_t EsrWnr = 1ull << 6;
    constexpr std::uint64_t EsrSasMask = 3ull << 22;
    constexpr std::uint64_t EsrIsv = 1ull << 24;

    if ((esr & (EsrWnr | EsrIsv)) != (EsrWnr | EsrIsv)) {
        return 0;
    }

    // Bit 22 distinguishes stores from their LDR counterparts in these encodings.
    if ((instruction & 0x00400000u) != 0) {
        return 0;
    }
    const bool str_unsigned = (instruction & 0x3B000000u) == 0x39000000u;
    // STUR uses the unscaled-immediate addressing mode (bits 11:10 == 00). This excludes
    // pre/post-indexed STR and STTR (unprivileged) encodings.
    const bool stur_unscaled = (instruction & 0x3B200C00u) == 0x38000000u;
    if (!str_unsigned && !stur_unscaled) {
        return 0;
    }

    // Q-register stores transfer 16 bytes and are outside the scalar register subset.
    if ((instruction & 0x00800000u) != 0) {
        return 0;
    }

    const auto encoded_size = std::uint64_t{1} << ((instruction >> 30) & 0x3u);
    const auto syndrome_size = std::uint64_t{1} << ((esr & EsrSasMask) >> 22);
    return encoded_size == syndrome_size ? syndrome_size : 0;
}

/// Computes the effective address for the supported no-writeback immediate forms. Returns
/// false for unsupported encodings or arithmetic overflow. The caller must also compare this
/// address with FAR; if a cross-page access faulted at a later byte/page, it must fall back.
template <typename Register>
inline bool ScalarStoreAddress(std::uint32_t instruction, std::uint64_t access_size,
                               const Register* regs, std::uint64_t sp,
                               std::uint64_t& address) noexcept {
    if ((instruction & 0x00400000u) != 0) {
        return false;
    }
    const bool str_unsigned = (instruction & 0x3B000000u) == 0x39000000u;
    const bool stur_unscaled = (instruction & 0x3B200C00u) == 0x38000000u;
    if ((!str_unsigned && !stur_unscaled) ||
        (access_size != 1 && access_size != 2 && access_size != 4 && access_size != 8) ||
        !regs) {
        return false;
    }

    const unsigned rn = (instruction >> 5) & 0x1fu;
    const std::uint64_t base = rn == 31 ? sp : static_cast<std::uint64_t>(regs[rn]);
    std::int64_t offset{};
    if (str_unsigned) {
        const auto imm12 = (instruction >> 10) & 0xfffu;
        offset = static_cast<std::int64_t>(imm12 * access_size);
    } else {
        auto imm9 = static_cast<std::int64_t>((instruction >> 12) & 0x1ffu);
        if (imm9 & 0x100) {
            imm9 -= 0x200;
        }
        offset = imm9;
    }

    if (offset >= 0) {
        const auto positive = static_cast<std::uint64_t>(offset);
        if (positive > UINT64_MAX - base) {
            return false;
        }
        address = base + positive;
    } else {
        const auto negative = static_cast<std::uint64_t>(-offset);
        if (negative > base) {
            return false;
        }
        address = base - negative;
    }
    return true;
}

} // namespace Common::Arm64
