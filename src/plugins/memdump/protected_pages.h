#ifndef MEMDUMP_PROTECTED_PAGES_H
#define MEMDUMP_PROTECTED_PAGES_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include <libvmi/libvmi.h>

#include "dump_budget.h"

/*
 * The frame of a page a Linux program took all rights from (PROT_NONE), out of
 * the entry a failed page walk ended at. 0 where the page is not in memory.
 *
 * Linux clears the present bit of such an entry and leaves the rest: the page
 * is in memory, with what the program wrote to it, and LibVMI, which goes by
 * that bit, takes it for one that is not. The global bit tells it from an entry
 * of the swap, and every bit of the address is inverted, as in all entries
 * without the present bit that are not 0 (against L1TF: pgtable-invert.h, on
 * any CPU). The kernel's NUMA balancing leaves the same for a page that the
 * program can use.
 */
inline addr_t linux_protected_frame(const page_info_t& info)
{
    static constexpr uint64_t PRESENT = 1ULL << 0, LARGE = 1ULL << 7, PROTNONE = 1ULL << 8;
    static constexpr uint64_t ADDRESS = 0x000ffffffffff000ULL, IN_LARGE = (2ULL << 20) - 1;
    const auto is_protected = [](uint64_t entry)
    {
        return (entry & (PRESENT | PROTNONE)) == PROTNONE;
    };

    const uint64_t large = info.x86_ia32e.pgd_value, entry = info.x86_ia32e.pte_value;
    if ((large & LARGE) && is_protected(large))
        return (~large & ADDRESS & ~IN_LARGE) | (info.vaddr & IN_LARGE & ~0xfffULL);
    if ((large & PRESENT) && !(large & LARGE) && is_protected(entry))
        return ~entry & ADDRESS;
    return 0;
}

/*
 * Maps those of `count` pages from va on that are null in `pages` and are only
 * out of the program's reach. Returns how many it mapped.
 * lookup(va, page_info_t*) is vmi_pagetable_lookup_extended(), map(pfns, count,
 * pages) vmi_mmap_guest_pfns(), which map_region() halves where Xen has no memory.
 */
template<typename Lookup, typename Map>
size_t map_protected_pages(Lookup&& lookup, Map&& map, addr_t va, void** pages, size_t count)
{
    static constexpr addr_t TABLE = 2ULL << 20;     // what one page table is for

    std::vector<unsigned long> pfns;
    std::vector<size_t> places;
    for (size_t i = 0; i < count;)
    {
        size_t next = i + 1;
        if (!pages[i])
        {
            const addr_t at = va + i * VMI_PS_4KB;
            page_info_t info = {};
            lookup(at, &info);
            info.vaddr = at;
            if (const addr_t frame = linux_protected_frame(info))
            {
                pfns.push_back(frame >> 12);
                places.push_back(i);
            }
            // Memory that is only reserved has no page table: 512 pages in one look
            else if (!info.x86_ia32e.pgd_value)
                next = i + (TABLE - (at & (TABLE - 1))) / VMI_PS_4KB;
        }
        i = next;
    }
    if (pfns.empty())
        return 0;

    std::vector<void*> mapped(pfns.size());
    unsigned failures = 0;
    map_region([&](size_t first, size_t number, void** to)
    {
        return map(pfns.data() + first, number, to);
    }, 0, pfns.size(), mapped.data(), failures);

    size_t found = 0;
    for (size_t i = 0; i < mapped.size(); i++)
        if (mapped[i])
        {
            pages[places[i]] = mapped[i];
            found++;
        }
    return found;
}

#endif
