// SPDX-FileCopyrightText: Copyright 2024 shadPS4 Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#include <cstddef>
#include <cstdint>
#include <cstring>
#include "common/arch.h"
#include "common/arm64_store_decode.h"
#include "common/signal_context.h"

#ifdef _WIN32
#include <windows.h>
#elif defined(__FreeBSD__)
#include <machine/npx.h>
#include <sys/ucontext.h>
#else
#include <sys/ucontext.h>
#endif

namespace Common {

void* GetRip(void* ctx) {
#if defined(_WIN32)
    return (void*)((EXCEPTION_POINTERS*)ctx)->ContextRecord->Rip;
#elif defined(__APPLE__) && defined(ARCH_X86_64)
    return (void*)((ucontext_t*)ctx)->uc_mcontext->__ss.__rip;
#elif defined(__APPLE__) && defined(ARCH_ARM64)
    return (void*)((ucontext_t*)ctx)->uc_mcontext->__ss.__pc;
#elif defined(__FreeBSD__)
    return (void*)((ucontext_t*)ctx)->uc_mcontext.mc_rip;
#elif defined(ARCH_X86_64)
    return (void*)((ucontext_t*)ctx)->uc_mcontext.gregs[REG_RIP];
#elif defined(ARCH_ARM64)
    return (void*)((ucontext_t*)ctx)->uc_mcontext.pc;
#else
#error "Unsupported architecture"
#endif
}

#if defined(__linux__) && defined(ARCH_ARM64)
// gow3: the kernel stores the data abort's ESR in a record of the signal frame's reserved area
// (struct esr_context of <asm/sigcontext.h>, which conflicts with glibc's signal headers).
static uint64_t FaultEsr(void* ctx) {
    const auto& mcontext = ((ucontext_t*)ctx)->uc_mcontext;
    return Common::Arm64::FindEsrContext(mcontext.__reserved, sizeof(mcontext.__reserved));
}
#endif

bool IsWriteError(void* ctx) {
#if defined(_WIN32)
    return ((EXCEPTION_POINTERS*)ctx)->ExceptionRecord->ExceptionInformation[0] == 1;
#elif defined(__APPLE__) && defined(ARCH_X86_64)
    return ((ucontext_t*)ctx)->uc_mcontext->__es.__err & 0x2;
#elif defined(__APPLE__) && defined(ARCH_ARM64)
    return ((ucontext_t*)ctx)->uc_mcontext->__es.__esr & 0x40;
#elif defined(__FreeBSD__) && defined(ARCH_X86_64)
    return ((ucontext_t*)ctx)->uc_mcontext.mc_err & 0x2;
#elif defined(ARCH_X86_64)
    return ((ucontext_t*)ctx)->uc_mcontext.gregs[REG_ERR] & 0x2;
#elif defined(__linux__) && defined(ARCH_ARM64)
    return FaultEsr(ctx) & 0x40; // ESR_ELx.WnR
#else
#error "Unsupported architecture"
#endif
}

u64 GetWriteAccessSize(void* ctx, u64 fault_address, u64& access_address) {
#if defined(__linux__) && defined(ARCH_ARM64)
    const uint64_t esr = FaultEsr(ctx);
    constexpr uint64_t EsrWnr = 1ull << 6;
    constexpr uint64_t EsrIsv = 1ull << 24;
    if ((esr & (EsrWnr | EsrIsv)) != (EsrWnr | EsrIsv)) {
        return 0;
    }
    uint32_t instruction{};
    std::memcpy(&instruction, GetRip(ctx), sizeof(instruction));
    const u64 size = Common::Arm64::ScalarStoreSize(instruction, esr);
    if (!size) {
        return 0;
    }
    const auto& mcontext = ((ucontext_t*)ctx)->uc_mcontext;
    u64 effective_address{};
    if (!Common::Arm64::ScalarStoreAddress(instruction, size, mcontext.regs, mcontext.sp,
                                           effective_address) ||
        effective_address != fault_address) {
        return 0;
    }
    access_address = effective_address;
    return size;
#else
    (void)ctx;
    (void)fault_address;
    (void)access_address;
    return 0;
#endif
}

} // namespace Common
