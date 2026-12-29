#ifndef LINUX_X32_SYSCALL_H
#define LINUX_X32_SYSCALL_H

#include <cstdint>

/*
 * The x32 ABI: 32-bit pointers in 64-bit mode, for any 64-bit program that sets bit 30 of the
 * number, on a kernel built with it (CONFIG_X86_X32). The registers are x86-64's, and so are the
 * numbers, but for those of the calls whose structures have pointers in them: these are 512 to 547.
 * A plugin that looks for the x86-64 number alone does not see such a call.
 */
namespace linux_x32
{

inline constexpr uint32_t SYSCALL_BIT = 0x40000000;
inline constexpr uint32_t FIRST_OWN = 512;

// arch/x86/entry/syscalls/syscall_64.tbl, "x32" lines, in the order of their numbers
inline constexpr uint16_t own[] =
{
    13,     // rt_sigaction
    15,     // rt_sigreturn
    16,     // ioctl
    19,     // readv
    20,     // writev
    45,     // recvfrom
    46,     // sendmsg
    47,     // recvmsg
    59,     // execve
    101,    // ptrace
    127,    // rt_sigpending
    128,    // rt_sigtimedwait
    129,    // rt_sigqueueinfo
    131,    // sigaltstack
    222,    // timer_create
    244,    // mq_notify
    246,    // kexec_load
    247,    // waitid
    273,    // set_robust_list
    274,    // get_robust_list
    278,    // vmsplice
    279,    // move_pages
    295,    // preadv
    296,    // pwritev
    297,    // rt_tgsigqueueinfo
    299,    // recvmmsg
    307,    // sendmmsg
    310,    // process_vm_readv
    311,    // process_vm_writev
    54,     // setsockopt
    55,     // getsockopt
    206,    // io_setup
    209,    // io_submit
    322,    // execveat
    327,    // preadv2
    328,    // pwritev2
};

// Whether the kernel takes `nr`, the low half of rax, for an x32 number. -1 and its like have the bit too.
inline bool is_x32(uint64_t nr)
{
    return (nr & ~static_cast<uint64_t>(0xfff)) == SYSCALL_BIT;
}

// The x86-64 number of the call that x32 number `nr` is
inline uint32_t to_x64(uint64_t nr)
{
    const uint32_t number = static_cast<uint32_t>(nr) & ~SYSCALL_BIT;
    const uint32_t at = number - FIRST_OWN;
    return at < sizeof(own) / sizeof(own[0]) ? own[at] : number;
}

} // namespace linux_x32

#endif
