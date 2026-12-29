#ifndef ROOTKITMON_GUEST_STRUCTS_H
#define ROOTKITMON_GUEST_STRUCTS_H

#include <array>
#include <cstring>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <libdrakvuf/libdrakvuf.h>

#include "private.h"

// Reading what a driver in the guest can have written: PE headers and linked
// lists. Kept apart from rootkitmon because it needs nothing but the bytes, and
// so can be tested without a guest.

namespace rootkitmon_ns
{

using pe_header_page_t = std::array<uint8_t, VMI_PS_4KB>;

static inline uint64_t align_by_page(uint64_t value)
{
    auto aligned_size   = value & ~(VMI_PS_4KB - 1);
    auto size_remainder = value &  (VMI_PS_4KB - 1);
    if (size_remainder)
        aligned_size += VMI_PS_4KB;
    return aligned_size;
}

/**
 * Enumerate PE sections with mem_execute and mem_not_paged flags.
 * Returns vector of <virtual address, aligned section size>
 *
 * `page` is a copy of the image's first page. Where its headers are and how many
 * sections there are is what the guest wrote: an image whose headers are not all
 * in this page has none here.
 */
static inline std::vector<std::pair<addr_t, size_t>> get_pe_sections(const pe_header_page_t& page, addr_t read_imagebase)
{
    std::vector<std::pair<addr_t, size_t>> out;

    dos_header_t dos_h;
    memcpy(&dos_h, page.data(), sizeof(dos_h));

    const size_t nt_offset = dos_h.e_lfanew;
    if (nt_offset > page.size() - sizeof(nt_headers_t))
        return out;

    file_header_t file_h;
    memcpy(&file_h, page.data() + nt_offset + offsetof(nt_headers_t, file_header), sizeof(file_h));

    const size_t table = nt_offset + offsetof(nt_headers_t, optional_header) + file_h.size_optional_header;
    if (table + file_h.num_sections * sizeof(section_header_t) > page.size())
        return out;

    for (size_t i = 0; i < file_h.num_sections; i++)
    {
        section_header_t section;
        memcpy(&section, page.data() + table + i * sizeof(section), sizeof(section));
        // Some sections (PAGE, INIT) might not be present in memory, that's why
        // we process only non pagable sections.
        // It is important to check for write access as well since there are sections
        // with RWX access rights on win7 and below. e.g. RWEXEC in hal.dll and ntoskrnl.
        if (section.characteristics & mem_not_paged && !(section.characteristics & mem_write))
        {
            auto aligned_size = align_by_page(section.virtual_size);
            out.emplace_back(section.virtual_address + read_imagebase, aligned_size);
        }
    }
    return out;
}

/**
 * A segment descriptor without what changes in it while nobody changes it: the
 * processor sets that a segment was used and that a task is running, and Windows
 * puts another TEB at the base of the one for 32-bit programs at every switch
 * to one of their threads. A base for ring 3's data gives nobody more rights.
 */
static inline uint64_t lasting_part(gdt_entry_t entry)
{
    if (!entry.s)
    {
        // The task state segments: 9 is one that is free, 11 one that runs. And their 16-bit ones.
        if ((entry.type & 5) == 1)
            entry.type &= ~2;
        return entry.entry;
    }

    const bool is_code = entry.type & 8;
    entry.type &= ~1;
    if (!is_code && entry.dpl == 3)
        entry.base_low = entry.base_mid = entry.base_high = 0;
    return entry.entry;
}

// The devices of one driver together with the ones attached to them: some
// hundred at most. And the filter callbacks of all volumes together with the
// volumes: ten volumes with ten filters for each of the 50 operations are 5000.
static constexpr size_t MAX_DRIVER_DEVICES = 4096;
static constexpr size_t MAX_FILTER_ENTRIES = 65536;

enum class walk_end
{
    complete,
    unreadable,     // a link leads out of memory
    endless,        // more entries than there can be: a link leads back into the list
};

/**
 * Visits a list in guest memory from `entry` on, to a zero link or to `head`.
 * `next(entry, &link)` reads the link of an entry and says whether it could.
 *
 * The links are the guest's, so a list need not come to either: it ends when
 * `left` entries are used up, which the caller counts over several lists.
 */
template<typename Next, typename Visit>
walk_end walk_guest_list(addr_t entry, addr_t head, size_t& left, Next&& next, Visit&& visit)
{
    while (entry && entry != head)
    {
        if (!left)
            return walk_end::endless;
        left--;

        visit(entry);
        if (!next(entry, &entry))
            return walk_end::unreadable;
    }
    return walk_end::complete;
}

}

#endif
