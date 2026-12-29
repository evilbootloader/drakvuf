#ifndef _INCLUDE_LINK_MAP
#define _INCLUDE_LINK_MAP

#include <algorithm>
#include <climits>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>

#include <libdrakvuf/libdrakvuf.h>

#include "dl_rendezvous_abi.hpp"

// Reading a process's link_map: the list of its libraries that ld.so keeps in
// the process's own memory, where the process can write what it likes. Kept
// apart from dl_rendezvous because it needs nothing but a way to read that
// memory, and so can be tested without a guest.

// A library's path. One copy, held by all that refers to the library: its
// hooks, its calls in progress, and the processes forked from the one that
// loaded it.
using so_path_t = std::shared_ptr<const std::string>;

// link_map base (l_addr) -> path (l_name)
using link_map_t = std::map<addr_t, so_path_t>;

// Reads that many bytes of the process at the address, all or nothing
using guest_read_t = std::function<bool(addr_t, void*, size_t)>;

// A list longer than this is corrupt or cyclic
constexpr unsigned LINK_MAP_MAX_NODES = 1024;

// The paths of one process, together. A desktop program with 300 libraries has
// about 15 KiB of them.
constexpr size_t LINK_MAP_MAX_NAME_BYTES = 256 * 1024;

enum class link_map_status
{
    ok,
    unreadable,
    too_large,      // over LINK_MAP_MAX_NAME_BYTES
};

// A path, or nothing when it cannot be read or does not end within PATH_MAX:
// ld.so cannot have opened a file by that name.
inline std::optional<std::string> read_link_map_name(const guest_read_t& read, addr_t va)
{
    std::string name;
    char buf[VMI_PS_4KB];

    while (name.size() < PATH_MAX)
    {
        // Page by page: the one behind the end may not be mapped
        const size_t size = std::min<size_t>(VMI_PS_4KB - (va & (VMI_PS_4KB - 1)), PATH_MAX - name.size());
        if (!read(va, buf, size))
            return std::nullopt;

        const size_t length = strnlen(buf, size);
        name.append(buf, length);
        if (length < size)
            return name;
        va += size;
    }
    return std::nullopt;
}

/*
 * The libraries listed from `node` on. An entry without a path, as the
 * executable's, is left out. A path that is in `known` at the same address is
 * not held a second time.
 *
 * All or nothing: a list read in part would report every library not reached
 * as unloaded.
 */
inline link_map_status read_link_map(const guest_read_t& read, addr_t node, const link_map_t& known,
    link_map_t& libs)
{
    size_t name_bytes = 0;

    for (unsigned guard = 0; node && guard < LINK_MAP_MAX_NODES; guard++)
    {
        addr_t l_addr, l_name, l_next;
        if (!read(node + LINK_MAP_ADDR, &l_addr, sizeof(l_addr)) ||
            !read(node + LINK_MAP_NAME, &l_name, sizeof(l_name)) ||
            !read(node + LINK_MAP_NEXT, &l_next, sizeof(l_next)))
            return link_map_status::unreadable;

        if (l_name)
        {
            auto name = read_link_map_name(read, l_name);
            if (name && !name->empty())
            {
                name_bytes += name->size();
                if (name_bytes > LINK_MAP_MAX_NAME_BYTES)
                    return link_map_status::too_large;

                auto same = known.find(l_addr);
                libs.emplace(l_addr, same != known.end() && *same->second == *name
                    ? same->second : std::make_shared<const std::string>(std::move(*name)));
            }
        }

        node = l_next;
    }
    return link_map_status::ok;
}

#endif
