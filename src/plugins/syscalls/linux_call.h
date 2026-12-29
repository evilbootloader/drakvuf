#ifndef SYSCALLS_LINUX_CALL_H
#define SYSCALLS_LINUX_CALL_H

#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "linux.h"
#include "plugins/helpers/linux_x32_syscall.h"

namespace syscalls_ns
{

/*
 * A Linux system call as the dispatcher was asked for it. Any number has one: a call that is in no
 * table is `syscall_<number>`, with the six registers a call can have its arguments in, since a
 * number left out would be one to hide behind.
 */
struct linux_call
{
    const syscall_t* sc = nullptr;
    uint64_t num = 0;           // as the kernel was given it, an x32 one with its bit
    const char* type = nullptr;
    bool x32 = false;           // made through the x32 ABI, which is not `type` "x32": that is a 32-bit call
    std::string unknown;        // the name of one in no table

    const char* name() const
    {
        return unknown.empty() ? sc->display_name : unknown.c_str();
    }
};

inline const arg_t unknown_arguments[] =
{
    { "arg0", "", DIR_IN, linux_unsigned_long },
    { "arg1", "", DIR_IN, linux_unsigned_long },
    { "arg2", "", DIR_IN, linux_unsigned_long },
    { "arg3", "", DIR_IN, linux_unsigned_long },
    { "arg4", "", DIR_IN, linux_unsigned_long },
    { "arg5", "", DIR_IN, linux_unsigned_long },
};
inline const syscall_t unknown_definition = { "unknown", "unknown", linux_long, 6, unknown_arguments };

inline std::string unknown_linux_call(uint64_t nr)
{
    return "syscall_" + std::to_string(nr);
}

static inline linux_call find_linux_call(uint64_t nr, bool ia32)
{
    linux_call call;
    call.num = nr;
    call.type = ia32 ? SYSCALL_TYPE_LINUX_X32 : SYSCALL_TYPE_LINUX_X64;
    call.x32 = !ia32 && linux_x32::is_x32(nr);
    call.sc = ia32 ? linuxsc::ia32_definition(nr) : linuxsc::x64_definition(call.x32 ? linux_x32::to_x64(nr) : nr);
    if (!call.sc)
    {
        call.sc = &unknown_definition;
        call.unknown = unknown_linux_call(nr);
    }
    return call;
}

/*
 * The memory, from the first address to before the second, whose mappings a call takes away or puts
 * others in the place of; nothing for a call that does not. All of it where the call does not say
 * how much, which only costs looking the files up again.
 */
static inline std::optional<std::pair<addr_t, addr_t>> unmapped_by(const syscall_t* sc, const std::vector<uint64_t>& args)
{
    constexpr uint64_t map_fixed = 0x10, mremap_fixed = 2, shm_remap = 040000;
    constexpr uint32_t ipc_shmat = 21, ipc_shmdt = 22;
    constexpr std::pair<addr_t, addr_t> everything{ 0, ~0ULL };
    const auto from = [](addr_t start, uint64_t size)
    {
        return std::pair<addr_t, addr_t>(start, start + size < start ? ~0ULL : start + size);
    };

    if (sc == &linuxsc::munmap && args.size() > 1)
        return from(args[0], args[1]);
    if ((sc == &linuxsc::mmap || sc == &linuxsc::ia32_mmap2) && args.size() > 3)
    {
        if (args[3] & map_fixed)
            return from(args[0], args[1]);
        return {};
    }
    // The end of the heap. What lies above the new one goes, up to the old one, which the call does
    // not say: far more than a heap has, and less than there is between it and the libraries
    if (sc == &linuxsc::brk && !args.empty() && args[0])
        return from(args[0], 1ULL << 40);
    if (sc == &linuxsc::mremap && args.size() > 3)
        return args[3] & mremap_fixed ? everything : from(args[0], args[1]);
    if (sc == &linuxsc::shmat && args.size() > 2)
    {
        if (args[2] & shm_remap)
            return everything;
        return {};
    }
    if (sc == &linuxsc::ia32_ipc && !args.empty())
    {
        const uint32_t what = args[0] & 0xffff;
        if (what == ipc_shmat || what == ipc_shmdt)
            return everything;
        return {};
    }
    // ia32_mmap has its arguments in memory. An exec's program has another mm_struct, and the next
    // one may be where the last one was.
    if (sc == &linuxsc::shmdt || sc == &linuxsc::ia32_mmap || sc == &linuxsc::execve || sc == &linuxsc::execveat)
        return everything;
    return {};
}

} // namespace syscalls_ns

#endif
