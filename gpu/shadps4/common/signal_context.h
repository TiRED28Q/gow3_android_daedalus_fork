// SPDX-FileCopyrightText: Copyright 2024 shadPS4 Emulator Project
// SPDX-License-Identifier: GPL-2.0-or-later

#pragma once

#include "common/types.h"

namespace Common {

void* GetXmmPointer(void* ctx, u8 index);

void* GetRip(void* ctx);

void IncrementRip(void* ctx, u64 length);

bool IsWriteError(void* ctx);

/// Exact byte width and effective address for a faulting scalar STR/STUR on Linux ARM64.
/// Returns zero when unknown or when the computed store address differs from FAR.
u64 GetWriteAccessSize(void* ctx, u64 fault_address, u64& access_address);

} // namespace Common