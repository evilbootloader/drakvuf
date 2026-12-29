#ifndef MEMDUMP_MODULE_LIST_H
#define MEMDUMP_MODULE_LIST_H

#include <cstddef>

#include <libdrakvuf/libdrakvuf.h>

// Looking a module up in the loader's list of a process, which lies in the
// process's own memory, where the process can write what it likes. Kept apart
// from stack_util.cpp because it needs nothing but a way to read that memory,
// and so can be tested without a guest.

// type of a pointer residing on stack
enum sptr_type_t
{
    ERROR,   // problem with stack inspection
    MAIN,    // pointer to a main module
    LINKED,  // pointer to some linked DLL module
    UNLINKED // pointer to some non-legit memory
};

// A process has some hundred modules. One whose list is longer than this has
// written the list itself.
static constexpr size_t MAX_LINKED_MODULES = 4096;

/*
 * Whether the module at `dll_base` is in the list from `head` on, and whether it
 * is the first in it, the executable. `read(address, &pointer)` reads a pointer
 * of the process, 4 bytes wide in a WOW64 list, and says whether it could.
 *
 * The list can lead back into itself without coming to its head. Then the module
 * is not among as many as there can be, which is UNLINKED and not ERROR: that
 * would let a process keep the heuristic from its code with one pointer.
 */
template<typename Read>
sptr_type_t find_linked_module(addr_t head, addr_t dll_base_rva, addr_t dll_base, Read&& read)
{
    addr_t module = head;
    for (size_t seen = 0; seen <= MAX_LINKED_MODULES; seen++)
    {
        addr_t next = 0;
        if (!read(module, &next))
            return ERROR;

        if (next == head || !next)
            return UNLINKED;

        addr_t base = 0;
        if (read(module + dll_base_rva, &base) && base == dll_base)
            return seen ? LINKED : MAIN;

        module = next;
    }
    return UNLINKED;
}

#endif
