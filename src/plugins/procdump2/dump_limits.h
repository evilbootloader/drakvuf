#ifndef PROCDUMP2_DUMP_LIMITS_H
#define PROCDUMP2_DUMP_LIMITS_H

#include <algorithm>
#include <cstdint>
#include <functional>
#include <vector>

#include <libdrakvuf/libdrakvuf.h>

// What a dump holds of a process that can make its address space as large as it
// likes: a mapping costs a program nothing until it is used. Kept apart from the
// plugin because it needs nothing but a way to look an address up in the
// process's page tables, and so can be tested without a guest.

namespace procdump2_ns
{

// One mapping, up to which it is dumped as it is, and all of a dump together
static constexpr uint64_t MAX_MAPPING_BYTES = 256ULL << 20;
static constexpr uint64_t MAX_DUMP_BYTES = 2ULL << 30;
// On Windows a program's image, which sandboxd reads out of the dump as one range (stagehints.py)
static constexpr uint64_t MAX_IMAGE_BYTES = 1ULL << 30;

/*
 * Where a program has put something, in memory or swapped out. Where a table is
 * missing all it would cover is skipped, so a terabyte takes a few thousand
 * lookups. A process can lay its tables out so that it takes far more: past a
 * number of them, for all mappings of a dump together, everything counts as used.
 */
class used_pages
{
public:
    // vmi_pagetable_lookup_extended() for the process: whether a page is mapped at the address, and the
    // entries that led there or as far as they led
    using lookup_t = std::function<bool(addr_t, page_info_t*)>;

    explicit used_pages(lookup_t lookup) : lookup{ std::move(lookup) } {}

    // The first one from `from` on, `to` when there is none
    addr_t next(addr_t from, addr_t to)
    {
        while (from < to)
        {
            const addr_t covered = empty_at(from);
            if (!covered)
                return from;
            from = (from | (covered - 1)) + 1;
        }
        return to;
    }

    // Where the used pages from `from` on end, which is one
    addr_t end_of_run(addr_t from, addr_t to)
    {
        while (left && (from += VMI_PS_4KB) < to && !empty_at(from));
        return left ? std::min(from, to) : to;
    }

private:
    // How much around the address has nothing in it, 0 when there is something
    addr_t empty_at(addr_t addr)
    {
        if (!left)
            return 0;
        left--;

        page_info_t page = {};
        if (lookup(addr, &page))
            return 0;

        // Not present and not empty is swapped out
        const auto& entries = page.x86_ia32e;
        return !entries.pml4e_value ? 512ULL << 30 : !entries.pdpte_value ? 1ULL << 30 :
            !entries.pgd_value ? 2ULL << 20 : !entries.pte_value ? VMI_PS_4KB : 0;
    }

    const lookup_t lookup;
    unsigned left = 1 << 20;
};

struct dump_region
{
    addr_t start;
    uint64_t size;
    bool is_code;       // an image, or executable when it was made
    bool is_file;
    bool is_private;    // no other process and no file has a part in what is there
};

/*
 * What is dumped of a Windows process's regions, in this order. Code comes
 * first and then the smaller before the larger: the time for the dumps is
 * limited too, and copying takes most of it where nothing is, a call for each
 * page. In the order of addresses a sample would keep its own code out of the
 * dump with empty regions below it.
 *
 * Private memory that was never used is left out, there are only zeros. Of a
 * region over MAX_MAPPING_BYTES the used pages are taken: a payload in a
 * reservation of some GiB is one, and every process has one of 2 TiB, for
 * control flow guard, with a few pages in use.
 *
 * True if something is left out that the program has used.
 */
inline bool limit_regions(std::vector<dump_region>& regions, used_pages& pages)
{
    std::vector<dump_region> kept;
    for (const auto& region : regions)
    {
        const addr_t end = region.start + region.size;
        if (region.size <= (region.is_code && region.is_file ? MAX_IMAGE_BYTES : MAX_MAPPING_BYTES))
        {
            if (!region.is_private || pages.next(region.start, end) != end)
                kept.push_back(region);
            continue;
        }

        for (addr_t from = pages.next(region.start, end); from < end;)
        {
            const addr_t to = pages.end_of_run(from, end);
            kept.push_back({ from, to - from, region.is_code, region.is_file, region.is_private });
            from = pages.next(to, end);
        }
    }

    std::stable_sort(kept.begin(), kept.end(), [](const dump_region& a, const dump_region& b)
    {
        return a.is_code != b.is_code ? a.is_code : a.size < b.size;
    });

    uint64_t left = MAX_DUMP_BYTES;
    bool cut = false;
    for (auto& region : kept)
    {
        const uint64_t size = std::min(region.size, left);
        cut = cut || size < region.size;
        region.size = size;
        left -= size;
    }
    kept.erase(std::remove_if(kept.begin(), kept.end(), [](const dump_region& region)
    {
        return !region.size;
    }), kept.end());

    regions = std::move(kept);
    return cut;
}

} // namespace procdump2_ns

#endif
