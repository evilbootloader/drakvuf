#ifndef PROCMON_IMAGE_PARTS_H
#define PROCMON_IMAGE_PARTS_H

#include <cstddef>
#include <cstdint>
#include <optional>

/*
 * The parts of an image in memory as the kernel mapped them: its header, and then its sections, each
 * with the protection that the file gives it. The kernel's list, because a program can write over the
 * header that it has of itself, and those that unpack themselves do.
 */
struct image_parts
{
    size_t subsection;          // _MMVAD.Subsection
    size_t control_area_size;
    size_t control_area, next, flags, ptes;     // of _SUBSECTION
    size_t protection_bit;      // of the flags, the first of five

    /*
     * Whether one of the pages from `first` to `last`, counted from the image's beginning, is in a part
     * that is not for code. Nothing when the list is not that of an image of so many pages.
     * read(address, to, size) is false for what is not there.
     */
    template<typename Read>
    std::optional<bool> has_data(uint64_t vad, uint64_t pages, uint64_t first, uint64_t last, Read&& read) const
    {
        uint64_t part = 0, area = 0;
        if (!read(vad + subsection, &part, sizeof(part)) || !part || !read(part + control_area, &area, sizeof(area)) || !area)
            return {};

        bool data = false;
        uint64_t end = 0;
        size_t count = 0;
        // The first one is behind the control area, a view may begin at another
        for (part = area + control_area_size; part; count++)
        {
            uint64_t owner = 0, after = 0;
            uint32_t size = 0, bits = 0;
            if (count > MAX_SECTIONS || !read(part + control_area, &owner, sizeof(owner)) || owner != area ||
                !read(part + next, &after, sizeof(after)) || !read(part + ptes, &size, sizeof(size)) ||
                !read(part + flags, &bits, sizeof(bits)))
                return {};
            const bool executable = bits >> protection_bit & MM_EXECUTE;
            if (size && !executable && first < end + size && last >= end)
                data = true;
            end += size;
            if (end > pages)
                return {};
            part = after;
        }
        // Not divided into parts: all of it has one protection
        if (end != pages || count < 2)
            return {};
        return data;
    }

private:
    static constexpr size_t MAX_SECTIONS = 65535;   // NumberOfSections has 16 bits
    static constexpr uint32_t MM_EXECUTE = 2;       // in each of the four that let run, and in no other
};

#endif
