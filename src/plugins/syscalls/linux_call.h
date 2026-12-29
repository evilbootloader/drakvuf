#ifndef SYSCALLS_LINUX_CALL_H
#define SYSCALLS_LINUX_CALL_H

#include <string>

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

} // namespace syscalls_ns

#endif
