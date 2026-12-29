#ifndef MEMDUMP_DUMP_BUDGET_H
#define MEMDUMP_DUMP_BUDGET_H

#include <algorithm>
#include <cstddef>
#include <cstdint>

#include <libdrakvuf/libdrakvuf.h>

// All dumps of a trace. The limit of one region is no limit on their number: 60
// refused mprotect calls left 3.75 GiB on the host in 10 s.
static constexpr uint64_t DUMP_MAX_TOTAL_BYTES = 2ULL << 30;
// What the files span beyond that without holding it, which costs a sample
// nothing but is hashed and scanned like the rest
static constexpr uint64_t DUMP_MAX_HOLE_BYTES = 2ULL << 30;

/*
 * The two above, as they are used up. Only memory that is there counts towards
 * the first: a call that names 64 MiB of nothing, which the kernel is about to
 * refuse, must not take the room of the payload that is unpacked later.
 *
 * `pages` is a region as vmi_mmap_guest() leaves it: null where a page is not in
 * memory.
 */
class dump_budget
{
public:
    static uint64_t present(void* const* pages, size_t count)
    {
        return (count - std::count(pages, pages + count, nullptr)) * VMI_PS_4KB;
    }

    // How many of a region's pages there is room for, from the first on: all of them, those before
    // the first hole once there is no room for holes, or none
    size_t room_for(void* const* pages, size_t count) const
    {
        if (count * VMI_PS_4KB - present(pages, count) > DUMP_MAX_HOLE_BYTES - holes)
            count = std::find(pages, pages + count, nullptr) - pages;
        return present(pages, count) <= DUMP_MAX_TOTAL_BYTES - data ? count : 0;
    }

    // For pages that room_for() had room for
    void take(void* const* pages, size_t count)
    {
        data += present(pages, count);
        holes += count * VMI_PS_4KB - present(pages, count);
    }

private:
    uint64_t data = 0;
    uint64_t holes = 0;
};

#endif
