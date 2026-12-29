#ifndef MEMDUMP_DUMP_BUDGET_H
#define MEMDUMP_DUMP_BUDGET_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>

#include <libdrakvuf/libdrakvuf.h>

// Of one region. Every size that a dump is asked for is the guest's in the end -- a syscall argument on Linux,
// NtWriteVirtualMemory's buffer length on Windows, a VAD or VMA the sample laid out -- so without a limit a sample
// that asks mprotect for a terabyte has this root process allocate a pointer per page, 2^28 of them, before the
// kernel has even refused the call.
static constexpr size_t DUMP_MAX_BYTES = 64ULL << 20;
// Of a region larger than that the beginning is dumped, this many times for a process: engines that compile at run time
// reserve 128 MiB and more, and free parts of it all the time
static constexpr unsigned DUMP_MAX_CUT = 4;
// All dumps of a trace. The limit of one region is no limit on their number: 60
// refused mprotect calls left 3.75 GiB on the host in 10 s.
static constexpr uint64_t DUMP_MAX_TOTAL_BYTES = 2ULL << 30;
// What the files span beyond that without holding it, which costs a sample
// nothing but is hashed and scanned like the rest
static constexpr uint64_t DUMP_MAX_HOLE_BYTES = 2ULL << 30;

// And how many files they are, each with its sidecar: the smallest takes 8 KiB, so without this the two limits above
// would let a sample that changes a byte between its calls leave half a million. Far more than are looked at by anyone.
static constexpr size_t DUMP_MAX_FILES = 16384;

/*
 * The limits above, as they are used up. Only memory that is there counts towards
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
        if (files >= DUMP_MAX_FILES)
            return 0;
        if (count * VMI_PS_4KB - present(pages, count) > DUMP_MAX_HOLE_BYTES - holes)
            count = std::find(pages, pages + count, nullptr) - pages;
        return present(pages, count) <= DUMP_MAX_TOTAL_BYTES - data ? count : 0;
    }

    // For a new file of pages that room_for() had room for
    void take(void* const* pages, size_t count)
    {
        files++;
        data += present(pages, count);
        holes += count * VMI_PS_4KB - present(pages, count);
    }

    // Whether the beginning of a region that is too large is dumped for this process, and that it was
    bool may_cut(vmi_pid_t pid) const
    {
        const auto it = cut.find(pid);
        return it == cut.end() || it->second < DUMP_MAX_CUT;
    }
    void count_cut(vmi_pid_t pid)
    {
        cut[pid]++;
    }

private:
    std::map<vmi_pid_t, unsigned> cut;
    uint64_t data = 0;
    uint64_t holes = 0;
    size_t files = 0;
};

/*
 * Maps `count` pages into `pages` with map(first, count, pages), which is vmi_mmap_guest(): one page of the region
 * that Xen has no memory behind, such as a device's, fails the whole of it. It is halved then, until such pages are
 * alone. They are null, like those that are not in memory, and so is what is left after a few of them.
 */
template<typename Map>
void map_region(Map&& map, size_t first, size_t count, void** pages, unsigned& failures)
{
    static constexpr unsigned MAX_FAILURES = 16;

    if (failures < MAX_FAILURES && map(first, count, pages))
        return;

    // Not null after a failure
    std::fill(pages, pages + count, nullptr);
    if (failures >= MAX_FAILURES)
        return;
    if (count <= 1)
    {
        failures++;
        return;
    }
    map_region(map, first, count / 2, pages, failures);
    map_region(map, first + count / 2, count - count / 2, pages + count / 2, failures);
}

#endif
