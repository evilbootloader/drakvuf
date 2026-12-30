#ifndef FILETRACER_LINUX_NAMES_H
#define FILETRACER_LINUX_NAMES_H

#include <array>
#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <libdrakvuf/libdrakvuf.h>

/*
 * The names a system call gives the kernel: what was in the program's memory
 * when the call came in, and what the kernel copied from there (struct
 * filename) and goes by. Another thread can write to that memory in between,
 * and put back what was there afterwards, so the first alone can be the name
 * of a file the call never touched.
 */
class call_names
{
public:
    // The next name of the call, in the order of its arguments. No text: it could not be read
    void add(addr_t at, std::optional<std::string> text)
    {
        names.push_back(name{ at, std::move(text), {} });
    }

    // Whether the kernel's copy of one is not known yet, and of what is at this address
    bool wants_any() const
    {
        for (const auto& name : names)
            if (name.at && !name.kernel)
                return true;
        return false;
    }
    bool wants(addr_t at) const
    {
        return find(at) < names.size();
    }

    // One address can be given for both names, which are copied one after the other
    void copied(addr_t at, std::string text)
    {
        const size_t i = find(at);
        if (i < names.size())
            names[i].kernel = std::move(text);
    }

    // Every name has been copied, and one of them is not what the call's record has
    bool to_correct() const
    {
        bool other = false;
        for (const auto& name : names)
        {
            if (!name.kernel)
                return false;
            other = other || name.kernel != name.read;
        }
        return other;
    }

    // Name i as far as it is known, the kernel's before what was read
    std::optional<std::string> text(size_t i) const
    {
        if (i >= names.size())
            return {};
        return names[i].kernel ? names[i].kernel : names[i].read;
    }

    // What name i was at the call, where the kernel copied another
    std::optional<std::string> replaced(size_t i) const
    {
        if (i >= names.size() || !names[i].kernel || !names[i].read || names[i].kernel == names[i].read)
            return {};
        return names[i].read;
    }

    bool empty() const
    {
        return names.empty();
    }

    // One is neither read nor copied
    bool unread() const
    {
        for (const auto& name : names)
            if (name.at && !name.kernel && !name.read)
                return true;
        return false;
    }

    size_t heap_bytes() const
    {
        size_t bytes = names.capacity() * sizeof(name);
        for (const auto& name : names)
            bytes += (name.read ? name.read->capacity() : 0) + (name.kernel ? name.kernel->capacity() : 0);
        return bytes;
    }

private:
    struct name
    {
        addr_t at;
        std::optional<std::string> read;
        std::optional<std::string> kernel;
    };
    std::vector<name> names;

    size_t find(addr_t at) const
    {
        size_t i = 0;
        while (i < names.size() && (names[i].kernel || !at || names[i].at != at))
            i++;
        return i;
    }
};

/*
 * Where the kernel has its copies and is about to use them: functions that are
 * given them, by argument. Chosen for how rarely they are called: one
 * breakpoint where a name is copied (getname_flags, or putname at the end)
 * would be hit for each stat of the guest too. Each row is a breakpoint of its
 * own, and can be left out: the names of its calls are then those at the entry.
 * The arguments are those of 5.15. An older kernel gives some of them the
 * address in the program's memory, which is not taken for a copy of the kernel's.
 */
struct kernel_name_function
{
    const char* name;
    std::array<int, 2> arguments;       // 0: none
};

static constexpr kernel_name_function kernel_name_functions[] =
{
    { "do_filp_open", { 2, 0 } },       // every open, and what is executed
    { "do_renameat2", { 2, 4 } },       // rename, renameat, renameat2
    { "do_unlinkat", { 2, 0 } },        // unlink, unlinkat
    { "do_rmdir", { 2, 0 } },           // rmdir, unlinkat of a directory
    { "do_mkdirat", { 2, 0 } },         // mkdir, mkdirat
    { "do_linkat", { 2, 4 } },          // link, linkat
    { "do_symlinkat", { 1, 3 } },       // symlink, symlinkat
    { "filename_lookup", { 2, 0 } },    // chmod, truncate, access, readlink, chdir; every stat comes here too
};

#endif
