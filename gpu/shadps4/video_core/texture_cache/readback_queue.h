#pragma once

#include <cstdint>
#include <cassert>
#include <deque>
#include <utility>

namespace VideoCore {

// Copies retire in submission order, including overlapping guest ranges.
template <typename Payload>
class ReadbackQueue {
public:
    struct Entry {
        std::uint64_t address, size, tick;
        Payload payload;
        bool valid = true;
        bool watched = true; ///< still protects its pages (see ReleaseOutside)
    };
    bool CanFit(std::uint64_t size) const {
        return entries.size() < 64 && size <= MaxBytes && bytes <= MaxBytes - size;
    }
    void Push(std::uint64_t address, std::uint64_t size, std::uint64_t tick, Payload payload) {
        assert(CanFit(size));
        entries.push_back({address, size, tick, std::move(payload)});
        bytes += size;
    }
    std::uint64_t RequiredTick(std::uint64_t address, std::uint64_t size) const {
        std::uint64_t tick = 0;
        for (const auto& entry : entries) {
            if (entry.valid && entry.watched && OverlapsPage(entry, address, size)) tick = entry.tick;
        }
        return tick;
    }
    template <typename Callback>
    void Cancel(std::uint64_t address, std::uint64_t size, Callback&& cancel) {
        for (auto& entry : entries) {
            if (entry.valid && OverlapsPage(entry, address, size)) {
                cancel(entry);
                entry.valid = false;
                entry.watched = false;
            }
        }
    }
    /// A write-only CPU store that covers every byte of a pending copy makes that copy
    /// obsolete. Drop its page watcher now, but retain the staging payload until its GPU tick
    /// retires; this prevents both a stale publish and premature reuse of GPU-owned memory.
    template <typename Supersede>
    unsigned SupersedeCovered(std::uint64_t address, std::uint64_t size,
                              std::uint64_t max_size, Supersede&& supersede) {
        if (!size || size > UINT64_MAX - address) {
            return 0;
        }
        const auto write_end = address + size;
        unsigned count = 0;
        for (auto& entry : entries) {
            if (!entry.valid || entry.size == 0 || entry.size > max_size ||
                entry.size > UINT64_MAX - entry.address) {
                continue;
            }
            const auto entry_end = entry.address + entry.size;
            if (address <= entry.address && write_end >= entry_end) {
                if (entry.watched) {
                    supersede(entry);
                }
                entry.valid = false;
                entry.watched = false;
                ++count;
            }
        }
        return count;
    }
    /// gow3: a CPU access to [address, address + size) that shares pages with small copies but
    /// not their bytes stops waiting for them: each such copy is unwatched (`release` drops its
    /// page protection) and still published when the GPU is done. Returns the copies released.
    template <typename Release>
    unsigned ReleaseOutside(std::uint64_t address, std::uint64_t size, std::uint64_t max_size,
                            Release&& release) {
        unsigned released = 0;
        for (auto& entry : entries) {
            if (!entry.valid || !entry.watched || entry.size > max_size || !size ||
                size > UINT64_MAX - address || entry.size > UINT64_MAX - entry.address ||
                !OverlapsPage(entry, address, size)) {
                // Invalid or wrapping ranges stay watched: an uncertain byte overlap must wait.
                continue;
            }
            const auto write_end = address + size;
            const auto entry_end = entry.address + entry.size;
            if (!(address < entry_end && entry.address < write_end)) {
                release(entry);
                entry.watched = false;
                ++released;
            }
        }
        return released;
    }
    template <typename Ready, typename Complete>
    void Retire(Ready&& ready, Complete&& complete) {
        while (!entries.empty() && ready(entries.front().tick)) {
            complete(entries.front());
            bytes -= entries.front().size;
            entries.pop_front();
        }
    }
    std::uint64_t Bytes() const { return bytes; }

private:
    static bool OverlapsPage(const Entry& entry, std::uint64_t address, std::uint64_t size) {
        if (!size) return false;
        constexpr auto Max = UINT64_MAX;
        if (entry.size > Max - entry.address || size > Max - address) {
            // Invalid/wrapping ranges must conservatively overlap rather than release a wait.
            return true;
        }
        const auto begin = entry.address & ~std::uint64_t{4095};
        const auto entry_end = entry.address + entry.size;
        const auto end = entry_end > Max - 4095 ? Max : (entry_end + 4095) & ~std::uint64_t{4095};
        return address < end && begin < address + size;
    }
    static constexpr std::uint64_t MaxBytes = 64ull << 20;
    std::deque<Entry> entries;
    std::uint64_t bytes = 0;
};
} // namespace VideoCore
