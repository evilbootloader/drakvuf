#ifndef _INCLUDE_LIBMON_MODULE_MAP
#define _INCLUDE_LIBMON_MODULE_MAP

#include <map>
#include <optional>
#include <set>
#include <string>

#include <libdrakvuf/libdrakvuf.h>

#include "libusermode-linux/link_map.hpp"

// Attributing an address to the library it lies in. Kept apart from libmon
// itself because it is pure lookup over a snapshot, with no guest access, and
// so is the one part of the plugin that can be tested directly.

// A library mapped in a process: where it starts (the map key) and where it
// ends. The dynamic linker reports only the start, so the end comes from the
// PT_LOAD headers and is 0 when those could not be read.
struct loaded_so
{
    so_path_t path;
    addr_t end;
    std::string build_id;   // GNU build ID, empty if unknown
};

// Load address -> library, for one process.
using so_map_t = std::map<addr_t, loaded_so>;

// The same, shared by a process and the ones forked from it until one of them
// loads or unloads a library: a fork costs the guest next to nothing, and a
// copy of the list for each would not be so cheap here.
class shared_so_map
{
public:
    const so_map_t& operator*() const
    {
        return *map;
    }

    const so_map_t* operator->() const
    {
        return map.get();
    }

    // To change it: from here on it is this process's own
    so_map_t& own()
    {
        if (map.use_count() > 1)
            map = std::make_shared<so_map_t>(*map);
        return *map;
    }

private:
    std::shared_ptr<so_map_t> map = std::make_shared<so_map_t>();
};

// Every process's executable, hooks or none: a list that grows may name
// one that is already running.
struct executable
{
    addr_t proc_base;
    addr_t dtb;
    so_path_t path;     // shared with the other processes that run it
    addr_t base;        // the page of its program headers, 0 when the kernel gave none
};
using executables_t = std::map<vmi_pid_t, executable>;

// What the paths of all of them can take, each counted once. One is up to 256
// names of 255 characters; one that a kernel module makes up can be 32 MiB.
constexpr size_t MAX_EXECUTABLE_PATH = 65536;
constexpr size_t MAX_EXECUTABLE_PATHS = 64ULL << 20;

// `path` for one more process: the one that is kept of it already, or a new
// one. nullptr when there is no room for it.
inline so_path_t executable_path(const executables_t& executables, const std::string& path)
{
    if (path.size() > MAX_EXECUTABLE_PATH)
        return nullptr;

    size_t bytes = 0;
    std::set<const std::string*> counted;
    for (const auto& [pid, exe] : executables)
    {
        if (*exe.path == path)
            return exe.path;
        if (counted.insert(exe.path.get()).second)
            bytes += exe.path->size();
    }
    if (bytes + path.size() > MAX_EXECUTABLE_PATHS)
        return nullptr;
    return std::make_shared<const std::string>(path);
}

// Fallback extent for a library whose program headers could not be read: no
// library is this large, so an address further than this past a load address
// belongs to something else entirely.
constexpr addr_t MODULE_SPAN_CAP = 0x10000000;

// Which library `addr` lies in, or nothing if it lies in none -- a heap
// block, a stack, or an anonymous mapping between two libraries.
inline std::optional<std::string> resolve_module_in(const so_map_t& loaded, addr_t addr)
{
    // First library loaded above addr; the one before it is the candidate.
    auto above = loaded.upper_bound(addr);
    if (above == loaded.begin())
        return std::nullopt;

    auto candidate = std::prev(above);
    addr_t end = candidate->second.end ? candidate->second.end
        : candidate->first + MODULE_SPAN_CAP;

    if (addr >= end)
        return std::nullopt;

    return *candidate->second.path;
}

#endif
