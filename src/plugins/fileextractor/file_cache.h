#ifndef FILEEXTRACTOR_FILE_CACHE_H
#define FILEEXTRACTOR_FILE_CACHE_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <vector>

/*
 * What the kernel has of a file in memory: the pages of its data section, which the file cache writes
 * into. They are read through the section's prototype PTEs, without a call in the guest. A 64-bit one.
 */
class file_cache
{
public:
    // Members of _SUBSECTION, and the size of the _CONTROL_AREA that the first one follows
    struct layout
    {
        size_t control_area_size;
        size_t control_area, base, next, starting_sector, ptes;
    };
    using reader = std::function<bool(uint64_t address, void* to, size_t size)>;

    enum class found
    {
        same,
        absent,     // not in memory, or not cached at all
        different,
    };

    // `area`: the file's _CONTROL_AREA, 0 when it has none
    file_cache(const layout& where, uint64_t area, reader read_virtual, reader read_physical)
        : where(where), area(area), next(area ? area + where.control_area_size : 0)
        , read_virtual(std::move(read_virtual)), read_physical(std::move(read_physical))
    {}

    // `different` when a byte is, whatever is absent
    found compare(uint64_t offset, const uint8_t* data, size_t size)
    {
        found result = found::same;
        while (size)
        {
            const size_t in_page = offset % PAGE, n = std::min<size_t>(size, PAGE - in_page);
            uint8_t page[PAGE];
            const auto frame = find_frame(offset / PAGE);
            if (!frame || !read_physical(*frame * PAGE + in_page, page, n))
                result = found::absent;
            else if (memcmp(page, data, n))
                return found::different;
            offset += n, data += n, size -= n;
        }
        return result;
    }

private:
    static constexpr size_t PAGE = 4096;
    // A file of some TiB. A list without an end is a driver's doing
    static constexpr size_t MAX_SUBSECTIONS = 65536;
    static constexpr uint64_t VALID = 1, PROTOTYPE = 1 << 10, TRANSITION = 1 << 11, FRAME = 0x000ffffffffff000;

    struct subsection
    {
        uint64_t first, end;    // pages of the file
        uint64_t base;          // of the prototype PTEs, 0 when they are not in use
    };

    layout where;
    uint64_t area, next;
    reader read_virtual, read_physical;
    std::vector<subsection> known;  // they follow each other in the file

    bool read_next()
    {
        uint64_t owner = 0, base = 0, after = 0;
        uint32_t ptes = 0, sector = 0;
        const uint64_t first = known.empty() ? 0 : known.back().end;
        if (!next || known.size() == MAX_SUBSECTIONS ||
            !read_virtual(next + where.control_area, &owner, sizeof(owner)) || owner != area ||
            !read_virtual(next + where.base, &base, sizeof(base)) ||
            !read_virtual(next + where.next, &after, sizeof(after)) ||
            !read_virtual(next + where.ptes, &ptes, sizeof(ptes)) || !ptes ||
            !read_virtual(next + where.starting_sector, &sector, sizeof(sector)) ||
            // By pages or by sectors of 512 bytes: descriptions differ
            (sector != static_cast<uint32_t>(first) && sector != static_cast<uint32_t>(first * 8)))
        {
            next = 0;
            return false;
        }
        known.push_back({ first, first + ptes, base });
        next = after;
        return true;
    }

    std::optional<uint64_t> find_frame(uint64_t page)
    {
        while (known.empty() || known.back().end <= page)
            if (!read_next())
                return {};
        const auto it = std::upper_bound(known.begin(), known.end(), page, [](uint64_t page, const subsection& s)
        {
            return page < s.end;
        });
        uint64_t pte = 0;
        if (!it->base || !read_virtual(it->base + (page - it->first) * sizeof(pte), &pte, sizeof(pte)))
            return {};
        // In transition the page has left the cache's view and is on its way to the disk
        if (!(pte & VALID) && ((pte & PROTOTYPE) || !(pte & TRANSITION)))
            return {};
        return (pte & FRAME) / PAGE;
    }
};

/*
 * Whether what is read there is a file's data at all. That the structures are as they are taken to be
 * is known once a page of a write was found there, which nearly every write of a program shows. A
 * Windows where none was found in so many writes has them somewhere else.
 */
class cache_trust
{
public:
    static constexpr unsigned MAX_WRITES = 64;

    bool is_lost() const
    {
        return !seen && writes >= MAX_WRITES;
    }

    // True once: when it is given up
    bool count(bool page_found)
    {
        if (seen || writes >= MAX_WRITES)
            return false;
        seen = page_found;
        return !seen && ++writes == MAX_WRITES;
    }

private:
    bool seen = false;
    unsigned writes = 0;
};

#endif
