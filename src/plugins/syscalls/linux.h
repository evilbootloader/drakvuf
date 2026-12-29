/*********************IMPORTANT DRAKVUF LICENSE TERMS***********************
 *                                                                         *
 * DRAKVUF (C) 2014-2024 Tamas K Lengyel.                                  *
 * Tamas K Lengyel is hereinafter referred to as the author.               *
 * This program is free software; you may redistribute and/or modify it    *
 * under the terms of the GNU General Public License as published by the   *
 * Free Software Foundation; Version 2 ("GPL"), BUT ONLY WITH ALL OF THE   *
 * CLARIFICATIONS AND EXCEPTIONS DESCRIBED HEREIN.  This guarantees your   *
 * right to use, modify, and redistribute this software under certain      *
 * conditions.  If you wish to embed DRAKVUF technology into proprietary   *
 * software, alternative licenses can be acquired from the author.         *
 *                                                                         *
 * Note that the GPL places important restrictions on "derivative works",  *
 * yet it does not provide a detailed definition of that term.  To avoid   *
 * misunderstandings, we interpret that term as broadly as copyright law   *
 * allows.  For example, we consider an application to constitute a        *
 * derivative work for the purpose of this license if it does any of the   *
 * following with any software or content covered by this license          *
 * ("Covered Software"):                                                   *
 *                                                                         *
 * o Integrates source code from Covered Software.                         *
 *                                                                         *
 * o Reads or includes copyrighted data files.                             *
 *                                                                         *
 * o Is designed specifically to execute Covered Software and parse the    *
 * results (as opposed to typical shell or execution-menu apps, which will *
 * execute anything you tell them to).                                     *
 *                                                                         *
 * o Includes Covered Software in a proprietary executable installer.  The *
 * installers produced by InstallShield are an example of this.  Including *
 * DRAKVUF with other software in compressed or archival form does not     *
 * trigger this provision, provided appropriate open source decompression  *
 * or de-archiving software is widely available for no charge.  For the    *
 * purposes of this license, an installer is considered to include Covered *
 * Software even if it actually retrieves a copy of Covered Software from  *
 * another source during runtime (such as by downloading it from the       *
 * Internet).                                                              *
 *                                                                         *
 * o Links (statically or dynamically) to a library which does any of the  *
 * above.                                                                  *
 *                                                                         *
 * o Executes a helper program, module, or script to do any of the above.  *
 *                                                                         *
 * This list is not exclusive, but is meant to clarify our interpretation  *
 * of derived works with some common examples.  Other people may interpret *
 * the plain GPL differently, so we consider this a special exception to   *
 * the GPL that we apply to Covered Software.  Works which meet any of     *
 * these conditions must conform to all of the terms of this license,      *
 * particularly including the GPL Section 3 requirements of providing      *
 * source code and allowing free redistribution of the work as a whole.    *
 *                                                                         *
 * Any redistribution of Covered Software, including any derived works,    *
 * must obey and carry forward all of the terms of this license, including *
 * obeying all GPL rules and restrictions.  For example, source code of    *
 * the whole work must be provided and free redistribution must be         *
 * allowed.  All GPL references to "this License", are to be treated as    *
 * including the terms and conditions of this license text as well.        *
 *                                                                         *
 * Because this license imposes special exceptions to the GPL, Covered     *
 * Work may not be combined (even as part of a larger work) with plain GPL *
 * software.  The terms, conditions, and exceptions of this license must   *
 * be included as well.  This license is incompatible with some other open *
 * source licenses as well.  In some cases we can relicense portions of    *
 * DRAKVUF or grant special permissions to use it in other open source     *
 * software.  Please contact tamas.k.lengyel@gmail.com with any such       *
 * requests.  Similarly, we don't incorporate incompatible open source     *
 * software into Covered Software without special permission from the      *
 * copyright holders.                                                      *
 *                                                                         *
 * If you have any questions about the licensing restrictions on using     *
 * DRAKVUF in other works, are happy to help.  As mentioned above,         *
 * alternative license can be requested from the author to integrate       *
 * DRAKVUF into proprietary applications and appliances.  Please email     *
 * tamas.k.lengyel@gmail.com for further information.                      *
 *                                                                         *
 * If you have received a written license agreement or contract for        *
 * Covered Software stating terms other than these, you may choose to use  *
 * and redistribute Covered Software under those terms instead of these.   *
 *                                                                         *
 * Source is provided to this software because we believe users have a     *
 * right to know exactly what a program is going to do before they run it. *
 * This also allows you to audit the software for security holes.          *
 *                                                                         *
 * Source code also allows you to port DRAKVUF to new platforms, fix bugs, *
 * and add new features.  You are highly encouraged to submit your changes *
 * on https://github.com/tklengyel/drakvuf, or by other methods.           *
 * By sending these changes, it is understood (unless you specify          *
 * otherwise) that you are offering unlimited, non-exclusive right to      *
 * reuse, modify, and relicense the code.  DRAKVUF will always be          *
 * available Open Source, but this is important because the inability to   *
 * relicense code has caused devastating problems for other Free Software  *
 * projects (such as KDE and NASM).                                        *
 * To specify special license conditions of your contributions, just say   *
 * so when you send them.                                                  *
 *                                                                         *
 * This program is distributed in the hope that it will be useful, but     *
 * WITHOUT ANY WARRANTY; without even the implied warranty of              *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the DRAKVUF   *
 * license file for more details (it's in a COPYING file included with     *
 * DRAKVUF, and also available from                                        *
 * https://github.com/tklengyel/drakvuf/COPYING)                           *
 *                                                                         *
 ***************************************************************************/
#ifndef SYSCALLS_LINUX_H
#define SYSCALLS_LINUX_H

#include <atomic>

#include "private.h"
#include "private_2.h"
#include "in_progress.h"
#include "traced_calls.h"

namespace syscalls_ns
{
struct linux_call;
}

class linux_syscalls : public syscalls_base
{
public:
    std::array<size_t, syscalls_ns::__PT_REGS_MAX> regs;
    std::unordered_map<uint64_t, std::unique_ptr<libhook::SyscallHook>> hooks;
    std::map<std::pair<uint64_t, addr_t>, std::unique_ptr<libhook::ReturnHook>> ret_hooks;

    // Helpers
    std::vector<uint64_t> build_arguments_buffer(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t pt_regs_addr,
        const syscalls_ns::syscall_t* sc, const char* syscall_type);
    bool get_pt_regs_addr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t* pt_regs_addr, addr_t* nr);
    bool register_hook(char* syscall_name, uint64_t syscall_number, const syscalls_ns::syscall_t* syscall_definition, bool is_x64);

    /*
     * Where a syscall was made from (get_origin in linux.cpp): pt_regs->ip, the instruction after
     * `syscall` or `int 0x80`, and the file mapped there -- "" for memory no file backs, "[vdso]"
     * for the vDSO, nothing when it could not be looked up. `bitness` the process's, for a 32-bit
     * syscall: 64 when a 64-bit process made it. 0 when unknown.
     */
    struct syscall_origin
    {
        addr_t caller = 0;
        std::optional<std::string> module;
        int bitness = 0;
        addr_t mm = 0;      // the mm_struct of the process
    };
    // The files mapped in an address space, by process and mm_struct: an exec replaces the
    // mm_struct, not the pid. Ordinary programs make syscalls from a few files each, but one can
    // map a file again and again and make a syscall from every mapping: started over when full.
    static constexpr size_t MAX_MAPPINGS_BYTES = 16ULL << 20;
    static constexpr size_t MAX_MAPPINGS_PER_MM = 4096;
    struct mapping
    {
        addr_t start;
        addr_t end;
        std::string name;
    };
    std::mutex mappings_mtx;
    std::map<std::pair<vmi_pid_t, addr_t>, std::vector<mapping>> mappings;
    size_t mappings_bytes = 0;
    syscalls_ns::unmaps_in_progress unmaps;     // by mm_struct
    void follow_unmap(drakvuf_trap_info_t* info, const syscalls_ns::linux_call& call, const std::vector<uint64_t>& arguments, addr_t mm);
    addr_t task_mm = 0;             // task_struct.mm
    addr_t mm_vdso = 0;             // mm_struct.context.vdso
    addr_t mm_vdso_image = 0;       // mm_struct.context.vdso_image
    addr_t vdso_image_size = 0;     // vdso_image.size
    addr_t file_path = 0;           // file.f_path
    addr_t vdso_image_32 = 0;       // the kernel's vdso_image_32: a 32-bit process's vDSO
    addr_t vdso_image_64 = 0;       // vdso_image_64 and vdso_image_x32: a 64-bit process's
    addr_t vdso_image_x32 = 0;
    bool setup_origin(drakvuf_t drakvuf);
    std::optional<std::string> resolve_module(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t mm, addr_t addr);
    syscall_origin get_origin(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t pt_regs_addr, const char* syscall_type);

    /*
     * What a tracer makes of a call the thread is stopped in (traced_calls.h). Only the kernel sysret
     * mode has the returns this needs, and only a 64-bit call is printed before its registers are
     * final. Nothing is kept or read until some program calls ptrace.
     * KNOWN GAP: ptrace is given the thread's number in the tracer's PID namespace. In another one
     * than the guest's own that is no number here, or another thread's, and the call is not looked at.
     */
    std::atomic<bool> tracing{ false };
    std::mutex traced_mtx;
    syscalls_ns::traced_calls traced;
    bool read_call_registers(drakvuf_t drakvuf, addr_t pt_regs_addr, syscalls_ns::call_registers& out);
    uint32_t follow_tracing(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const syscalls_ns::linux_call& call, const std::vector<uint64_t>& arguments,
        addr_t pt_regs_addr, addr_t ret_addr, addr_t result_va);
    void registers_written(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint32_t tid);

    // Print information. `replaces`: the name of the call this one was made of
    void print_syscall(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const syscalls_ns::linux_call& call, std::vector<uint64_t> arguments, const syscall_origin& origin,
        const std::string& replaces = {});
    void print_kernel_sysret(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const pending_syscall& call) override;
    // The syscall's result when the hooked function returns: read from result_va, or rax when 0
    uint64_t syscall_result(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t result_va);
    // pt_regs->ax for the dispatchers that store the result there and return void
    addr_t result_va_of(drakvuf_trap_info_t* info, addr_t pt_regs_addr);

    // The syscall hooks don't create per-call return hooks, so they can run on several vCPU threads at once
    bool hooks_mt_safe() const;

    // Callbacks
    event_response_t linux_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t linux_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    bool trap_syscall_table_entries(drakvuf_t drakvuf);
    bool trap_syscall_table_entries_legacy(drakvuf_t drakvuf);

    linux_syscalls(drakvuf_t drakvuf, const syscalls_config* config, output_format_t output);
};
namespace syscalls_ns
{

#define SYSCALL_TYPE_LINUX_X32 "x32"
#define SYSCALL_TYPE_LINUX_X64 "x64"

namespace linuxsc
{

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-braces"

SYSCALL(read, linux_ssize_t,
    "fd",    "", DIR_IN,    linux_int,
    "buf",   "", DIR_IN,    linux_void_ptr,
    "count", "", DIR_OUT,   linux_size_t
);
SYSCALL(write, linux_ssize_t,
    "fd",    "", DIR_IN,    linux_int,
    "buf",   "", DIR_OUT,   linux_void_ptr,
    "count", "", DIR_OUT,   linux_size_t
);
SYSCALL(open, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "flags",    "", DIR_IN, linux_size_t,
    "mode",     "", DIR_IN, linux_mode_t
);
SYSCALL(close, linux_int,
    "fd", "", DIR_IN, linux_int,
);
SYSCALL(openat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "flags",    "", DIR_IN, linux_int,
    "mode",     "", DIR_IN, linux_mode_t,
);
SYSCALL(stat, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_stat_ptr,
);
SYSCALL_EX(newstat, stat, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_void_ptr,
);
SYSCALL(fstat, linux_int,
    "fd",      "", DIR_IN, linux_int,
    "statbuf", "", DIR_IN, linux_stat_ptr,
);
SYSCALL_EX(newfstat, fstat, linux_int,
    "fd",      "", DIR_IN, linux_int,
    "statbuf", "", DIR_IN, linux_stat_ptr,
);
SYSCALL(lstat, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_stat_ptr,
);
SYSCALL_EX(newlstat, lstat, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_stat_ptr,
);
SYSCALL(poll, linux_int,
    "fds",     "", DIR_IN, linux_stat_ptr,
    "nfds",    "", DIR_IN, linux_nfds_t,
    "timeout", "", DIR_IN, linux_int,
);
SYSCALL(lseek, linux_off_t,
    "fd",     "", DIR_IN, linux_int,
    "offset", "", DIR_IN, linux_off_t,
    "whence", "", DIR_IN, linux_int,
);
SYSCALL(mmap, linux_void_ptr,
    "addr",   "", DIR_IN, linux_void_ptr,
    "length", "", DIR_IN, linux_size_t,
    "prot",   "", DIR_IN, linux_intmask_prot_,
    "flags",  "", DIR_IN, linux_intmask_map_,
    "fd",     "", DIR_IN, linux_int,
    "offset", "", DIR_IN, linux_off_t,
);
SYSCALL(mprotect, linux_int,
    "start", "", DIR_IN, linux_size_t,
    "len",   "", DIR_IN, linux_size_t,
    "prot",  "", DIR_IN, linux_intmask_prot_,
);
SYSCALL(munmap, linux_int,
    "addr",   "", DIR_IN, linux_void_ptr,
    "length", "", DIR_IN, linux_size_t,
);
SYSCALL(brk, linux_int,
    "addr", "", DIR_IN, linux_void_ptr,
);
SYSCALL(rt_sigaction, linux_int,
    "signum", "", DIR_IN, linux_int,
    "act",    "", DIR_IN, linux_sigaction_ptr,
    "oldact", "", DIR_IN, linux_sigaction_ptr,
);
SYSCALL(rt_sigprocmask, linux_int,
    "how",    "", DIR_IN, linux_int,
    "set",    "", DIR_IN, linux_sigset_t_ptr,
    "oldset", "", DIR_IN, linux_sigset_t_ptr,
);
SYSCALL(rt_sigreturn, linux_int);
SYSCALL(ioctl, linux_int,
    "fd",      "", DIR_IN, linux_int,
    "request", "", DIR_IN, linux_int,
);
SYSCALL(pread64, linux_ssize_t,
    "fd",     "", DIR_IN, linux_int,
    "buf",    "", DIR_IN, linux_void_ptr,
    "count",  "", DIR_IN, linux_size_t,
    "offset", "", DIR_IN, linux_off64_t,
);
SYSCALL(pwrite64, linux_ssize_t,
    "fd",     "", DIR_IN, linux_int,
    "buf",    "", DIR_IN, linux_void_ptr,
    "count",  "", DIR_IN, linux_size_t,
    "offset", "", DIR_IN, linux_off64_t,
);
SYSCALL(readv, linux_ssize_t,
    "fd",     "", DIR_IN, linux_int,
    "iov",    "", DIR_IN, linux_iovec_ptr,
    "iovcnt", "", DIR_IN, linux_int,
);
SYSCALL(writev, linux_ssize_t,
    "fd",     "", DIR_IN, linux_int,
    "iov",    "", DIR_IN, linux_iovec_ptr,
    "iovcnt", "", DIR_IN, linux_int,
);
SYSCALL(access, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mode", "", DIR_IN, linux_int,
);
SYSCALL(pipe, linux_int,
    "pipefd", "", DIR_IN, linux_void_ptr, // int[2]
);
SYSCALL(select, linux_int,
    "nfds",      "", DIR_IN, linux_int,
    "readfds",   "", DIR_IN, linux_fd_set_ptr,
    "writefds",  "", DIR_IN, linux_fd_set_ptr,
    "exceptfds", "", DIR_IN, linux_fd_set_ptr,
    "timeout",   "", DIR_IN, linux_timeval_ptr,
);
SYSCALL(sched_yield, linux_int);
SYSCALL(mremap, linux_void_ptr,
    "old_address", "", DIR_IN, linux_void_ptr,
    "old_size",    "", DIR_IN, linux_size_t,
    "new_size",    "", DIR_IN, linux_size_t,
    "flags",       "", DIR_IN, linux_unsigned_long,
);
SYSCALL(msync, linux_int,
    "addr",   "", DIR_IN, linux_void_ptr,
    "length", "", DIR_IN, linux_size_t,
    "flags",  "", DIR_IN, linux_int,
);
SYSCALL(mincore, linux_int,
    "addr",   "", DIR_IN, linux_void_ptr,
    "length", "", DIR_IN, linux_size_t,
    "vec",    "", DIR_IN, linux_uchar_ptr,
);
SYSCALL(madvise, linux_int,
    "addr",   "", DIR_IN, linux_void_ptr,
    "length", "", DIR_IN, linux_size_t,
    "advice", "", DIR_IN, linux_int,
);
SYSCALL(shmget, linux_int,
    "key",    "", DIR_IN, linux_key_t,
    "size",   "", DIR_IN, linux_int,
    "shmflg", "", DIR_IN, linux_int,
);
SYSCALL(shmat, linux_void_ptr,
    "shmid",   "", DIR_IN, linux_int,
    "shmaddr", "", DIR_IN, linux_void_ptr,
    "shmflg",  "", DIR_IN, linux_int,
);
SYSCALL(shmctl, linux_int,
    "shmid", "", DIR_IN, linux_int,
    "cmd",   "", DIR_IN, linux_int,
    "buf",   "", DIR_IN, linux_shmid_ds_ptr,
);
SYSCALL(dup, linux_int,
    "oldfd", "", DIR_IN, linux_int
);
SYSCALL(dup2, linux_int,
    "oldfd", "", DIR_IN, linux_int,
    "newfd", "", DIR_IN, linux_int,
);
SYSCALL(pause, linux_int);
// A very expensive syscall, the interception of which will greatly slow down the guest
// It is recommended to exclude it using the filter file
SYSCALL(nanosleep, linux_int,
    "req", "", DIR_IN, linux_void_ptr,
    "rem", "", DIR_IN, linux_void_ptr,
);
SYSCALL(getitimer, linux_int,
    "which",      "", DIR_IN, linux_int,
    "curr_value", "", DIR_IN, linux_void_ptr,
);
SYSCALL(alarm, linux_size_t,
    "seconds", "", DIR_IN, linux_size_t,
);
SYSCALL(setitimer, linux_int,
    "which",     "", DIR_IN, linux_int,
    "new_value", "", DIR_IN, linux_timespec_ptr,
    "old_value", "", DIR_IN, linux_timespec_ptr,
);
SYSCALL(getpid, linux_pid_t);
SYSCALL(sendfile64, linux_ssize_t,
    "out_fd", "", DIR_IN, linux_int,
    "in_fd",  "", DIR_IN, linux_int,
    "offset", "", DIR_IN, linux_off64_t_ptr,
    "count",  "", DIR_IN, linux_size_t,
);
SYSCALL(socket, linux_int,
    "domain",   "", DIR_IN, linux_int,
    "type",     "", DIR_IN, linux_int,
    "protocol", "", DIR_IN, linux_int,
);
SYSCALL(connect, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "addr",    "", DIR_IN, linux_sockaddr_ptr,
    "addrlen", "", DIR_IN, linux_socklen_t,
);
SYSCALL(accept, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "addr",    "", DIR_OUT, linux_sockaddr_ptr,
    "addrlen", "", DIR_INOUT, linux_socklen_t_ptr,
);
SYSCALL(sendto, linux_ssize_t,
    "sockfd",    "", DIR_IN, linux_int,
    "buf",       "", DIR_IN, linux_void_ptr,
    "len",       "", DIR_IN, linux_size_t,
    "flags",     "", DIR_IN, linux_int,
    "dest_addr", "", DIR_IN, linux_sockaddr_ptr,
    "addrlen",   "", DIR_IN, linux_socklen_t,
);
SYSCALL(recvfrom, linux_int,
    "sockfd",   "", DIR_IN, linux_int,
    "buf",      "", DIR_IN, linux_void_ptr,
    "len",      "", DIR_IN, linux_size_t,
    "flags",    "", DIR_IN, linux_int,
    "src_addr", "", DIR_OUT, linux_sockaddr_ptr,
    "addrlen",  "", DIR_INOUT, linux_socklen_t_ptr,
);
SYSCALL(sendmsg, linux_ssize_t,
    "sockfd", "", DIR_IN, linux_int,
    "msg",    "", DIR_IN, linux_msghdr_ptr,
    "flags",  "", DIR_IN, linux_int,
);
SYSCALL(recvmsg, linux_int,
    "sockfd", "", DIR_IN, linux_int,
    "msg",    "", DIR_INOUT, linux_msghdr_ptr,
    "flags",  "", DIR_IN, linux_int,
);
SYSCALL(shutdown, linux_int,
    "sockfd", "", DIR_IN, linux_int,
    "how",    "", DIR_IN, linux_int,
);
SYSCALL(bind, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "addr",    "", DIR_IN, linux_sockaddr_ptr,
    "addrlen", "", DIR_IN, linux_socklen_t,
);
SYSCALL(listen, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "backlog", "", DIR_IN, linux_int,
);
SYSCALL(getsockname, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "addr",    "", DIR_OUT, linux_sockaddr_ptr,
    "addrlen", "", DIR_INOUT, linux_socklen_t_ptr,
);
SYSCALL(getpeername, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "addr",    "", DIR_OUT, linux_sockaddr_ptr,
    "addrlen", "", DIR_INOUT, linux_socklen_t_ptr,
);
SYSCALL(socketpair, linux_int,
    "domain",   "", DIR_IN, linux_int,
    "type",     "", DIR_IN, linux_int,
    "protocol", "", DIR_IN, linux_int,
    "sv",       "", DIR_IN, linux_void_ptr, // int[2]
);
SYSCALL(setsockopt, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "level",   "", DIR_IN, linux_int,
    "optname", "", DIR_IN, linux_int,
    "optval",  "", DIR_IN, linux_void_ptr,
    "optlen",  "", DIR_IN, linux_socklen_t,
);
SYSCALL(getsockopt, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "level",   "", DIR_IN, linux_int,
    "optname", "", DIR_IN, linux_int,
    "optval",  "", DIR_IN, linux_void_ptr,
    "optlen",  "", DIR_IN, linux_socklen_t_ptr,
);
// We can ignore these syscalls because there is a better interpretation going on in the procmon plugin
// procmon
// The arguments of the kernel's prototypes: a failed exec leaves no other trace of what was
// tried, procmon's hook being past the binary format's check.
// x86_64's order; i386's clone has tls before child_tidptr (ia32_clone).
SYSCALL(clone, linux_void,
    "clone_flags",   "", DIR_IN, linux_unsigned_long,
    "newsp",         "", DIR_IN, linux_unsigned_long,
    "parent_tidptr", "", DIR_IN, linux_int_ptr,
    "child_tidptr",  "", DIR_IN, linux_int_ptr,
    "tls",           "", DIR_IN, linux_unsigned_long,
);
SYSCALL(fork, linux_void);
SYSCALL(vfork, linux_void);
SYSCALL(execve, linux_void,
    "filename", "", DIR_IN, linux_char_ptr,
    "argv",     "", DIR_IN, linux_void_ptr, // char *[]
    "envp",     "", DIR_IN, linux_void_ptr, // char *[]
);
SYSCALL(exit, linux_void);
// end procmon
SYSCALL(wait4, linux_pid_t,
    "pid",     "", DIR_IN, linux_pid_t,
    "wstatus", "", DIR_IN, linux_int_ptr,
    "options", "", DIR_IN, linux_int,
    "rusage",  "", DIR_IN, linux_rusage_ptr,
);
SYSCALL(kill, linux_int,
    "pid", "", DIR_IN, linux_pid_t,
    "sig", "", DIR_IN, linux_int,
);
SYSCALL(uname, linux_int);
SYSCALL(semget, linux_int,
    "key",    "", DIR_IN, linux_key_t,
    "nsems",  "", DIR_IN, linux_int,
    "semflg", "", DIR_IN, linux_int,
);
SYSCALL(semop, linux_int,
    "semid", "", DIR_IN, linux_int,
    "sops",  "", DIR_IN, linux_sembuf_ptr,
    "nsops", "", DIR_IN, linux_unsigned,
);
SYSCALL(semctl, linux_int,
    "semid",  "", DIR_IN, linux_int,
    "semnum", "", DIR_IN, linux_int,
    "cmd",    "", DIR_IN, linux_int,
);
SYSCALL(shmdt, linux_void);
SYSCALL(msgget, linux_void);
SYSCALL(msgsnd, linux_void);
SYSCALL(msgrcv, linux_void);
SYSCALL(msgctl, linux_void);
SYSCALL(fcntl, linux_int,
    "fd",  "", DIR_IN, linux_int,
    "cmd", "", DIR_IN, linux_int,
);
SYSCALL(flock, linux_int,
    "fd",  "", DIR_IN, linux_int,
    "operation", "", DIR_IN, linux_int,
);
SYSCALL(fsync, linux_int,
    "fd",  "", DIR_IN, linux_int,
);
SYSCALL(fdatasync, linux_int,
    "fd",  "", DIR_IN, linux_int,
);
SYSCALL(truncate, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "length",   "", DIR_IN, linux_off_t,
);
SYSCALL(ftruncate, linux_int,
    "fd",     "", DIR_IN, linux_int,
    "length", "", DIR_IN, linux_off_t,
);
SYSCALL(getdents, linux_int,
    "fd",    "", DIR_IN, linux_unsigned_int,
    "dirp",  "", DIR_IN, linux_dirent_ptr,
    "count", "", DIR_IN, linux_unsigned_int,
);
SYSCALL(getcwd, linux_char_ptr);
SYSCALL(chdir, linux_int,
    "path", "", DIR_IN, linux_char_ptr,
);
SYSCALL(fchdir, linux_int,
    "fd", "", DIR_IN, linux_int,
);
// filetracer
SYSCALL(rename, linux_int,
    "oldpath", "", DIR_IN, linux_char_ptr,
    "newpath", "", DIR_IN, linux_char_ptr,
);
SYSCALL(mkdir, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mode",     "", DIR_IN, linux_mode_t,
);
SYSCALL(rmdir, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
);
SYSCALL(creat, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mode",    "", DIR_IN, linux_mode_t,
);
SYSCALL(link, linux_int,
    "oldpath", "", DIR_IN, linux_char_ptr,
    "newpath", "", DIR_IN, linux_char_ptr,
);
SYSCALL(unlink, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
);
SYSCALL(symlink, linux_int,
    "target",   "", DIR_IN, linux_char_ptr,
    "linkpath", "", DIR_IN, linux_char_ptr,
);
SYSCALL(readlink, linux_ssize_t,
    "pathname", "", DIR_IN, linux_char_ptr,
    "buf",      "", DIR_IN, linux_char_ptr,
    "bufsiz",   "", DIR_IN, linux_size_t,
);
SYSCALL(chmod, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mode",     "", DIR_IN, linux_mode_t,
);
SYSCALL(fchmod, linux_int,
    "fd",   "", DIR_IN, linux_int,
    "mode", "", DIR_IN, linux_mode_t,
);
SYSCALL(chown, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "owner",    "", DIR_IN, linux_uid_t,
    "group",    "", DIR_IN, linux_gid_t,
);
SYSCALL(fchown, linux_int,
    "fd",    "", DIR_IN, linux_int,
    "owner", "", DIR_IN, linux_uid_t,
    "group", "", DIR_IN, linux_gid_t,
);
SYSCALL(lchown, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "owner",    "", DIR_IN, linux_uid_t,
    "group",    "", DIR_IN, linux_gid_t,
);
// end filetracer
SYSCALL(umask, linux_mode_t,
    "mask", "", DIR_IN, linux_mode_t,
);
SYSCALL(gettimeofday, linux_int);
SYSCALL(getrlimit, linux_int);
SYSCALL(getrusage, linux_int);
SYSCALL(sysinfo, linux_int);
SYSCALL(times, linux_clock_t);
// ptracemon
SYSCALL(ptrace, linux_long,
    "request", "", DIR_IN, linux_ptrace_request,
    "pid",     "", DIR_IN, linux_pid_t,
    "addr",    "", DIR_IN, linux_void_ptr,
    "data",    "", DIR_IN, linux_void_ptr,
);
// end ptracemon
SYSCALL(getuid, linux_uid_t);
SYSCALL(syslog, linux_int,
    "type", "", DIR_IN, linux_int,
    "bufp", "", DIR_IN, linux_char_ptr,
    "len",  "", DIR_IN, linux_int,
);
SYSCALL(getgid, linux_gid_t);
SYSCALL(setuid, linux_int,
    "uid", "", DIR_IN, linux_uid_t,
);
SYSCALL(setgid, linux_int,
    "gid", "", DIR_IN, linux_gid_t,
);
SYSCALL(geteuid, linux_uid_t);
SYSCALL(getegid, linux_gid_t);
SYSCALL(setpgid, linux_int,
    "pid",  "", DIR_IN, linux_pid_t,
    "pgid", "", DIR_IN, linux_pid_t,
);
SYSCALL(getppid, linux_pid_t);
SYSCALL(getpgrp, linux_pid_t);
SYSCALL(setsid, linux_pid_t);
SYSCALL(setreuid, linux_int,
    "ruid", "", DIR_IN, linux_uid_t,
    "euid", "", DIR_IN, linux_uid_t,
);
SYSCALL(setregid, linux_int,
    "rgid", "", DIR_IN, linux_gid_t,
    "egid", "", DIR_IN, linux_gid_t,
);
SYSCALL(getgroups, linux_int);
SYSCALL(setgroups, linux_int,
    "gidsetsize", "", DIR_IN, linux_int,
    "grouplist",  "", DIR_IN, linux_void_ptr, // gid_t *
);
SYSCALL(setresuid, linux_int,
    "ruid", "", DIR_IN, linux_uid_t,
    "euid", "", DIR_IN, linux_uid_t,
    "suid", "", DIR_IN, linux_uid_t,
);
SYSCALL(getresuid, linux_int);
SYSCALL(setresgid, linux_int,
    "rgid", "", DIR_IN, linux_gid_t,
    "egid", "", DIR_IN, linux_gid_t,
    "sgid", "", DIR_IN, linux_gid_t,
);
SYSCALL(getresgid, linux_int);
SYSCALL(getpgid, linux_pid_t,
    "pid", "", DIR_IN, linux_pid_t,
);
SYSCALL(setfsuid, linux_int,
    "fsuid", "", DIR_IN, linux_uid_t,
);
SYSCALL(setfsgid, linux_int,
    "fsgid", "", DIR_IN, linux_gid_t,
);
SYSCALL(getsid, linux_pid_t,
    "pid", "", DIR_IN, linux_pid_t,
);
SYSCALL(capget, linux_int,
    "header",  "", DIR_IN, linux_void_ptr, // cap_user_header_t
    "dataptr", "", DIR_IN, linux_void_ptr, // cap_user_data_t
);
SYSCALL(capset, linux_int,
    "header", "", DIR_IN, linux_void_ptr, // cap_user_header_t
    "data",   "", DIR_IN, linux_void_ptr, // cap_user_data_t
);
SYSCALL(rt_sigpending, linux_int);
SYSCALL(rt_sigtimedwait, linux_int);
SYSCALL(rt_sigqueueinfo, linux_int,
    "pid",   "", DIR_IN, linux_pid_t,
    "sig",   "", DIR_IN, linux_int,
    "uinfo", "", DIR_IN, linux_void_ptr, // siginfo_t *
);
SYSCALL(rt_sigsuspend, linux_int);
SYSCALL(sigaltstack, linux_int);
SYSCALL(utime, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "times",    "", DIR_IN, linux_utimbuf_ptr,
);
// filetracer
SYSCALL(mknod, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mode",     "", DIR_IN, linux_mode_t,
    "dev",      "", DIR_IN, linux_dev_t,
);
// end filetracer
SYSCALL(uselib, linux_int,
    "library", "", DIR_IN, linux_char_ptr,
);
SYSCALL(personality, linux_int,
    "persona", "", DIR_IN, linux_unsigned_long,
);
SYSCALL(ustat, linux_int);
SYSCALL(statfs, linux_int,
    "path", "", DIR_IN, linux_char_ptr,
    "buf",  "", DIR_IN, linux_statfs_ptr,
);
SYSCALL(fstatfs, linux_int,
    "fd",  "", DIR_IN, linux_int,
    "buf", "", DIR_IN, linux_statfs_ptr,
);
SYSCALL(sysfs, linux_int);
SYSCALL(getpriority, linux_int,
    "which", "", DIR_IN, linux_int,
    "who",   "", DIR_IN, linux_int,
);
SYSCALL(setpriority, linux_int,
    "which", "", DIR_IN, linux_int,
    "who",   "", DIR_IN, linux_int,
    "prio",  "", DIR_IN, linux_int,
);
SYSCALL(sched_setparam, linux_int,
    "pid",   "", DIR_IN, linux_pid_t,
    "param", "", DIR_IN, linux_sched_param_ptr,
);
SYSCALL(sched_getparam, linux_int,
    "pid",   "", DIR_IN, linux_pid_t,
    "param", "", DIR_IN, linux_sched_param_ptr,
);
SYSCALL(sched_setscheduler, linux_int,
    "pid",    "", DIR_IN, linux_pid_t,
    "policy", "", DIR_IN, linux_int,
    "param",  "", DIR_IN, linux_sched_param_ptr,
);
SYSCALL(sched_getscheduler, linux_int,
    "pid", "", DIR_IN, linux_pid_t,
);
SYSCALL(sched_get_priority_max, linux_int,
    "policy", "", DIR_IN, linux_int,
);
SYSCALL(sched_get_priority_min, linux_int,
    "policy", "", DIR_IN, linux_int,
);
SYSCALL(sched_rr_get_interval, linux_int,
    "pid", "", DIR_IN, linux_pid_t,
    "tp",  "", DIR_IN, linux_timespec_ptr,
);
SYSCALL(mlock, linux_int,
    "addr", "", DIR_IN, linux_void_ptr,
    "len",  "", DIR_IN, linux_size_t,
);
SYSCALL(munlock, linux_int,
    "addr", "", DIR_IN, linux_void_ptr,
    "len",  "", DIR_IN, linux_size_t,
);
SYSCALL(mlockall, linux_int,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(munlockall, linux_int);
SYSCALL(vhangup, linux_int);
SYSCALL(modify_ldt, linux_int);
SYSCALL(pivot_root, linux_int,
    "new_root", "", DIR_IN, linux_char_ptr,
    "put_old",  "", DIR_IN, linux_char_ptr,
);
SYSCALL(_sysctl, linux_int,
    "args", "", DIR_IN, linux_sysctl_args_ptr,
);
SYSCALL(prctl, linux_int,
    "option", "", DIR_IN, linux_intopt_pr_,
    "arg2",   "", DIR_IN, linux_unsigned_long,
    "arg3",   "", DIR_IN, linux_unsigned_long,
    "arg4",   "", DIR_IN, linux_unsigned_long,
    "arg5",   "", DIR_IN, linux_unsigned_long,
);
SYSCALL(arch_prctl, linux_int,
    "code", "", DIR_IN, linux_intopt_arch_,
    "addr", "", DIR_IN, linux_unsigned_long,
);
SYSCALL(adjtimex, linux_int,
    "buf", "", DIR_IN, linux_timex_ptr,
);
SYSCALL(setrlimit, linux_int,
    "resource", "", DIR_IN, linux_int,
    "rlim",     "", DIR_IN, linux_rlimit_ptr,
);
// filetracer
SYSCALL(chroot, linux_int,
    "path", "", DIR_IN, linux_char_ptr,
);
// end filetracer
SYSCALL(sync, linux_void);
SYSCALL(acct, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
);
SYSCALL(settimeofday, linux_int); // useless information
SYSCALL(mount, linux_int,
    "source",         "", DIR_IN, linux_char_ptr,
    "target",         "", DIR_IN, linux_char_ptr,
    "filesystemtype", "", DIR_IN, linux_char_ptr,
    "mountflags",     "", DIR_IN, linux_unsigned_long,
    "data",           "", DIR_IN, linux_void_ptr,
);
SYSCALL(umount2, linux_int,
    "target", "", DIR_IN, linux_char_ptr,
    "flags",  "", DIR_IN, linux_int,
);
SYSCALL(swapon, linux_int,
    "path",      "", DIR_IN, linux_char_ptr,
    "swapflags", "", DIR_IN, linux_int,
);
SYSCALL(swapoff, linux_int,
    "path", "", DIR_IN, linux_char_ptr,
);
SYSCALL(reboot, linux_int,
    "magic",  "", DIR_IN, linux_int,
    "magic2", "", DIR_IN, linux_int,
    "cmd",    "", DIR_IN, linux_int,
    "arg",    "", DIR_IN, linux_void_ptr,
);
SYSCALL(sethostname, linux_int,
    "name", "", DIR_IN, linux_char_ptr,
    "len",  "", DIR_IN, linux_size_t,
);
SYSCALL(setdomainname, linux_int,
    "name", "", DIR_IN, linux_char_ptr,
    "len",  "", DIR_IN, linux_size_t,
);
SYSCALL(iopl, linux_int,
    "level", "", DIR_IN, linux_int,
);
SYSCALL(ioperm, linux_int,
    "from",    "", DIR_IN, linux_unsigned_long,
    "num",     "", DIR_IN, linux_unsigned_long,
    "turn_on", "", DIR_IN, linux_int,
);
SYSCALL(create_module, linux_caddr_t,
    "name", "", DIR_IN, linux_char_ptr,
    "size", "", DIR_IN, linux_size_t,
);
SYSCALL(init_module, linux_int,
    "module_image", "", DIR_IN, linux_void_ptr,
    "len",          "", DIR_IN, linux_size_t,
    "param_values", "", DIR_IN, linux_char_ptr,
);
SYSCALL(delete_module, linux_int,
    "name",  "", DIR_IN, linux_char_ptr,
    "flags", "", DIR_IN, linux_size_t,
);
SYSCALL(get_kernel_syms, linux_int);
SYSCALL(query_module, linux_int,
    "name",    "", DIR_IN, linux_char_ptr,
    "wchich",  "", DIR_IN, linux_int,
    "buf",     "", DIR_IN, linux_void_ptr,
    "bufsize", "", DIR_IN, linux_size_t,
    "ret",     "", DIR_IN, linux_size_t_ptr,
);
SYSCALL(quotactl, linux_int,
    "cmd",     "", DIR_IN, linux_int,
    "special", "", DIR_IN, linux_char_ptr,
    "id",      "", DIR_IN, linux_int,
    "addr",    "", DIR_IN, linux_caddr_t,
);
SYSCALL(nfsservctl, linux_int,
    "cmd",  "", DIR_IN, linux_int,
    "argp", "", DIR_IN, linux_nfsctl_arg_ptr,
    "resp", "", DIR_IN, linux_nfsctl_res_ptr,
);
SYSCALL(getpmsg, linux_void);
SYSCALL(putpmsg, linux_void);
SYSCALL(afs_syscall, linux_void);
SYSCALL(tuxcall, linux_void);
SYSCALL(security, linux_void);
SYSCALL(gettid, linux_pid_t);
SYSCALL(readahead, linux_ssize_t,
    "fd",     "", DIR_IN, linux_int,
    "offset", "", DIR_IN, linux_off64_t,
    "count",  "", DIR_IN, linux_size_t,
);
SYSCALL(setxattr, linux_int,
    "path",  "", DIR_IN, linux_char_ptr,
    "name",  "", DIR_IN, linux_char_ptr,
    "value", "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_size_t,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(lsetxattr, linux_int,
    "path",  "", DIR_IN, linux_char_ptr,
    "name",  "", DIR_IN, linux_char_ptr,
    "value", "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_size_t,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(fsetxattr, linux_int,
    "fd",    "", DIR_IN, linux_char_ptr,
    "name",  "", DIR_IN, linux_char_ptr,
    "value", "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_size_t,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(getxattr, linux_ssize_t,
    "path",  "", DIR_IN, linux_char_ptr,
    "name",  "", DIR_IN, linux_char_ptr,
    "value", "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_size_t,
);
SYSCALL(lgetxattr, linux_ssize_t,
    "path",  "", DIR_IN, linux_char_ptr,
    "name",  "", DIR_IN, linux_char_ptr,
    "value", "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_size_t,
);
SYSCALL(fgetxattr, linux_ssize_t,
    "fd",    "", DIR_IN, linux_char_ptr,
    "name",  "", DIR_IN, linux_char_ptr,
    "value", "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_size_t,
);
SYSCALL(listxattr, linux_ssize_t,
    "path", "", DIR_IN, linux_char_ptr,
    "list", "", DIR_INOUT, linux_char_ptr,
    "size", "", DIR_IN, linux_size_t,
);
SYSCALL(llistxattr, linux_ssize_t,
    "path", "", DIR_IN, linux_char_ptr,
    "list", "", DIR_INOUT, linux_char_ptr,
    "size", "", DIR_IN, linux_size_t,
);
SYSCALL(flistxattr, linux_ssize_t,
    "fd",   "", DIR_IN, linux_char_ptr,
    "list", "", DIR_INOUT, linux_char_ptr,
    "size", "", DIR_IN, linux_size_t,
);
SYSCALL(removexattr, linux_int,
    "path", "", DIR_IN, linux_char_ptr,
    "name", "", DIR_IN, linux_char_ptr,
);
SYSCALL(lremovexattr, linux_int,
    "path", "", DIR_IN, linux_char_ptr,
    "name", "", DIR_IN, linux_char_ptr,
);
SYSCALL(fremovexattr, linux_int,
    "fd",   "", DIR_IN, linux_int,
    "name", "", DIR_IN, linux_char_ptr,
);
SYSCALL(tkill, linux_int,
    "pid", "", DIR_IN, linux_pid_t,
    "sig", "", DIR_IN, linux_int,
);
SYSCALL(time, linux_void);
SYSCALL(futex, linux_int,
    "uaddr",     "", DIR_IN, linux_void_ptr,
    "futex_op",  "", DIR_IN, linux_int,
    "val",       "", DIR_IN, linux_unsigned_int,
    "timeout",   "", DIR_IN, linux_void_ptr,
    "uaddr2",    "", DIR_IN, linux_void_ptr,
    "val3",      "", DIR_IN, linux_unsigned_int,
);
SYSCALL(sched_setaffinity, linux_int,
    "pid",           "", DIR_IN, linux_pid_t,
    "len",           "", DIR_IN, linux_unsigned_int,
    "user_mask_ptr", "", DIR_IN, linux_unsigned_long_ptr,
);
SYSCALL(sched_getaffinity, linux_int,
    "pid",           "", DIR_IN, linux_pid_t,
    "len",           "", DIR_IN, linux_unsigned_int,
    "user_mask_ptr", "", DIR_IN, linux_unsigned_long_ptr,
);
SYSCALL(set_thread_area, linux_int);
SYSCALL(io_setup, linux_int);
SYSCALL(io_destroy, linux_int);
SYSCALL(io_getevents, linux_int);
SYSCALL(io_submit, linux_int);
SYSCALL(io_cancel, linux_int);
SYSCALL(get_thread_area, linux_int);
SYSCALL(lookup_dcookie, linux_int);
SYSCALL(epoll_create, linux_int);
SYSCALL(epoll_ctl_old, linux_void);
SYSCALL(epoll_wait_old, linux_void);
SYSCALL(remap_file_pages, linux_void);
SYSCALL(getdents64, linux_int,
    "fd",    "", DIR_IN, linux_unsigned_int,
    "dirp",  "", DIR_IN, linux_linux_dirent64_ptr,
    "count", "", DIR_IN, linux_unsigned_int,
);
SYSCALL(set_tid_address, linux_int);
SYSCALL(restart_syscall, linux_int);
SYSCALL(semtimedop, linux_void);
SYSCALL(fadvise64, linux_void);
SYSCALL(timer_create, linux_void);
SYSCALL(timer_settime, linux_void);
SYSCALL(timer_gettime, linux_void);
SYSCALL(timer_getoverrun, linux_void);
SYSCALL(timer_delete, linux_void);
SYSCALL(clock_settime, linux_void);
SYSCALL(clock_gettime, linux_void);
SYSCALL(clock_getres, linux_void);
SYSCALL(clock_nanosleep, linux_void);
SYSCALL(exit_group, linux_void,
    "status", "", DIR_IN, linux_int,
);
SYSCALL(epoll_wait, linux_void);
SYSCALL(epoll_ctl, linux_void);
SYSCALL(tgkill, linux_int,
    "tgid", "", DIR_IN, linux_int,
    "pid",  "", DIR_IN, linux_int,
    "sig",  "", DIR_IN, linux_int,
);
SYSCALL(utimes, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "times",    "", DIR_IN, linux_void_ptr, // struct timeval[2]
);
SYSCALL(vserver, linux_void);
SYSCALL(mbind, linux_void);
SYSCALL(set_mempolicy, linux_void);
SYSCALL(get_mempolicy, linux_void);
SYSCALL(mq_open, linux_void,
    "name",  "", DIR_IN, linux_char_ptr,
    "oflag", "", DIR_IN, linux_int,
);
SYSCALL(mq_unlink, linux_int,
    "name",  "", DIR_IN, linux_char_ptr,
);
SYSCALL(mq_timedsend, linux_void);
SYSCALL(mq_timedreceive, linux_void);
SYSCALL(mq_notify, linux_void);
SYSCALL(mq_getsetattr, linux_void);
SYSCALL(kexec_load, linux_void,
    "entry",       "", DIR_IN, linux_unsigned_long,
    "nr_segments", "", DIR_IN, linux_unsigned_long,
    "segments",    "", DIR_IN, linux_void_ptr, // struct kexec_segment *
    "flags",       "", DIR_IN, linux_unsigned_long,
);
SYSCALL(waitid, linux_void,
    "which",   "", DIR_IN, linux_int,
    "pid",     "", DIR_IN, linux_pid_t,
    "infop",   "", DIR_IN, linux_void_ptr, // struct siginfo *
    "options", "", DIR_IN, linux_int,
    "ru",      "", DIR_IN, linux_rusage_ptr,
);
SYSCALL(add_key, linux_key_serial_t,
    "type",        "", DIR_IN, linux_char_ptr,
    "description", "", DIR_IN, linux_char_ptr,
    "payload",     "", DIR_IN, linux_void_ptr,
    "plen",        "", DIR_IN, linux_size_t,
    "keyring",     "", DIR_IN, linux_key_serial_t,
);
SYSCALL(request_key, linux_key_serial_t,
    "type",         "", DIR_IN, linux_char_ptr,
    "description",  "", DIR_IN, linux_char_ptr,
    "callout_info", "", DIR_IN, linux_char_ptr,
    "dest_keyring", "", DIR_IN, linux_key_serial_t,
);
SYSCALL(keyctl, linux_long,
    "operation", "", DIR_IN, linux_int,
    "arg2",      "", DIR_IN, linux_size_t,
    "arg3",      "", DIR_IN, linux_size_t,
    "arg4",      "", DIR_IN, linux_size_t,
    "arg5",      "", DIR_IN, linux_size_t,
);
SYSCALL(ioprio_set, linux_void);
SYSCALL(ioprio_get, linux_void);
SYSCALL(inotify_init, linux_void);
SYSCALL(inotify_add_watch, linux_int,
    "fd",       "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mask",     "", DIR_IN, linux_uint32_t,
);
SYSCALL(inotify_rm_watch, linux_int,
    "fd", "", DIR_IN, linux_int,
    "wd", "", DIR_IN, linux_uint32_t,
);
SYSCALL(migrate_pages, linux_int,
    "pid",       "", DIR_IN, linux_int,
    "maxnode",   "", DIR_IN, linux_unsigned_long,
    "old_nodes", "", DIR_IN, linux_unsigned_long_ptr,
    "new_nodes", "", DIR_IN, linux_unsigned_long_ptr,
);
SYSCALL(mkdirat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mode",     "", DIR_IN, linux_mode_t,
);
SYSCALL(mknodat, linux_int,
    "dirfd",     "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mode",     "", DIR_IN, linux_mode_t,
    "dev",      "", DIR_IN, linux_dev_t,
);
SYSCALL(fchownat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "owner",    "", DIR_IN, linux_uid_t,
    "group",    "", DIR_IN, linux_gid_t,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(futimesat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "times",    "", DIR_IN, linux_void_ptr, // struct timeval[2]
);
SYSCALL(newfstatat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_stat_ptr,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(unlinkat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(renameat, linux_int,
    "olddirfd", "", DIR_IN, linux_int,
    "oldpath",  "", DIR_IN, linux_char_ptr,
    "newdirfd", "", DIR_IN, linux_int,
    "newpath",  "", DIR_IN, linux_char_ptr,
);
SYSCALL(linkat, linux_int,
    "olddirfd", "", DIR_IN, linux_int,
    "oldpath",  "", DIR_IN, linux_char_ptr,
    "newdirfd", "", DIR_IN, linux_int,
    "newpath",  "", DIR_IN, linux_char_ptr,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(symlinkat, linux_int,
    "target",   "", DIR_IN, linux_char_ptr,
    "newdirfd", "", DIR_IN, linux_int,
    "linkpath", "", DIR_IN, linux_char_ptr,
);
SYSCALL(readlinkat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "buf",      "", DIR_INOUT, linux_char_ptr,
    "bufsize",  "", DIR_IN, linux_size_t,
);
SYSCALL(fchmodat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mode",     "", DIR_IN, linux_mode_t,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(faccessat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "mode",     "", DIR_IN, linux_int,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(pselect6, linux_int);
SYSCALL(ppoll, linux_int);
SYSCALL(unshare, linux_int,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(set_robust_list, linux_void);
SYSCALL(get_robust_list, linux_void);
SYSCALL(splice, linux_void,
    "fd_in",   "", DIR_IN, linux_int,
    "off_in",  "", DIR_IN, linux_off64_t_ptr,
    "fd_out",  "", DIR_IN, linux_int,
    "off_out", "", DIR_IN, linux_off64_t_ptr,
    "len",     "", DIR_IN, linux_size_t,
    "flags",   "", DIR_IN, linux_unsigned_int,
);
SYSCALL(tee, linux_long,
    "fd_in",  "", DIR_IN, linux_int,
    "fd_out", "", DIR_IN, linux_int,
    "len",    "", DIR_IN, linux_size_t,
    "flags",  "", DIR_IN, linux_unsigned_int,
);
SYSCALL(sync_file_range, linux_void);
SYSCALL(vmsplice, linux_void,
    "fd",      "", DIR_IN, linux_int,
    "iov",     "", DIR_IN, linux_iovec_ptr,
    "nr_segs", "", DIR_IN, linux_unsigned_long,
    "flags",   "", DIR_IN, linux_unsigned_int,
);
SYSCALL(move_pages, linux_void);
SYSCALL(utimensat, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "times",    "", DIR_IN, linux_void_ptr, // struct timeval[2]
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(epoll_pwait, linux_void);
SYSCALL(signalfd, linux_void);
SYSCALL(timerfd_create, linux_int,
    "clockid", "", DIR_IN, linux_int,
    "flags",   "", DIR_IN, linux_int,
);
SYSCALL(eventfd, linux_int,
    "initval", "", DIR_IN, linux_unsigned_int,
    "flags",   "", DIR_IN, linux_int,
);
SYSCALL(fallocate, linux_long,
    "fd",     "", DIR_IN, linux_int,
    "mode",   "", DIR_IN, linux_int,
    "offset", "", DIR_IN, linux_loff_t,
    "len",    "", DIR_IN, linux_loff_t,
);
SYSCALL(timerfd_settime, linux_int,
    "fd",        "", DIR_IN, linux_int,
    "flags",     "", DIR_IN, linux_int,
    "new_value", "", DIR_IN, linux_itimerspec_ptr,
    "old_value", "", DIR_IN, linux_itimerspec_ptr,
);
SYSCALL(timerfd_gettime, linux_int,
    "fd",         "", DIR_IN, linux_int,
    "curr_value", "", DIR_IN, linux_itimerspec_ptr,
);
SYSCALL(accept4, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "addr",    "", DIR_OUT, linux_sockaddr_ptr,
    "addrlen", "", DIR_INOUT, linux_socklen_t_ptr,
    "flags",   "", DIR_IN, linux_int,
);
SYSCALL(signalfd4, linux_int);
SYSCALL(eventfd2, linux_int,
    "initval", "", DIR_IN, linux_unsigned_int,
    "flags",   "", DIR_IN, linux_int,
);
SYSCALL(epoll_create1, linux_int,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(dup3, linux_int,
    "oldfd", "", DIR_IN, linux_int,
    "newfd", "", DIR_IN, linux_int,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(pipe2, linux_int,
    "fildes", "", DIR_IN, linux_void_ptr, // int[2]
    "flags",  "", DIR_IN, linux_int,
);
SYSCALL(inotify_init1, linux_int,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(preadv, linux_int,
    "fd",    "", DIR_IN, linux_unsigned_long,
    "vec",   "", DIR_IN, linux_iovec_ptr,
    "vlen",  "", DIR_IN, linux_unsigned_long,
    "pos_l", "", DIR_IN, linux_unsigned_long,
    "pos_h", "", DIR_IN, linux_unsigned_long,
);
SYSCALL(pwritev, linux_int,
    "fd",    "", DIR_IN, linux_unsigned_long,
    "vec",   "", DIR_IN, linux_iovec_ptr,
    "vlen",  "", DIR_IN, linux_unsigned_long,
    "pos_l", "", DIR_IN, linux_unsigned_long,
    "pos_h", "", DIR_IN, linux_unsigned_long,
);
SYSCALL(rt_tgsigqueueinfo, linux_int,
    "tgid",  "", DIR_IN, linux_pid_t,
    "pid",   "", DIR_IN, linux_pid_t,
    "sig",   "", DIR_IN, linux_int,
    "uinfo", "", DIR_IN, linux_void_ptr, // siginfo_t *
);
SYSCALL(perf_event_open, linux_int,
    "attr_uptr", "", DIR_IN, linux_void_ptr, // struct perf_event_attr *
    "pid",       "", DIR_IN, linux_pid_t,
    "cpu",       "", DIR_IN, linux_int,
    "group_fd",  "", DIR_IN, linux_int,
    "flags",     "", DIR_IN, linux_unsigned_long,
);
SYSCALL(recvmmsg, linux_int,
    "sockfd",  "", DIR_IN, linux_int,
    "msgvec",  "", DIR_IN, linux_mmsghdr_ptr,
    "vlen",    "", DIR_IN, linux_unsigned_int,
    "flags",   "", DIR_IN, linux_unsigned_int,
    "timeout", "", DIR_IN, linux_timespec_ptr,
);
SYSCALL(fanotify_init, linux_int,
    "flags",         "", DIR_IN, linux_unsigned_int,
    "event_f_flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL(fanotify_mark, linux_int,
    "fanotify_id", "", DIR_IN, linux_int,
    "flags",       "", DIR_IN, linux_unsigned_int,
    "mask",        "", DIR_IN, linux_uint64_t,
    "dirfd",       "", DIR_IN, linux_int,
    "pathname",    "", DIR_IN, linux_char_ptr,
);
SYSCALL(prlimit64, linux_int,
    "pid",      "", DIR_IN, linux_pid_t,
    "resource", "", DIR_IN, linux_unsigned_int,
    "new_rlim", "", DIR_IN, linux_void_ptr, // struct rlimit64 *
    "old_rlim", "", DIR_IN, linux_void_ptr, // struct rlimit64 *
);
SYSCALL(name_to_handle_at, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "handle",   "", DIR_IN, linux_file_handle_ptr,
    "mount_id", "", DIR_IN, linux_int_ptr,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(open_by_handle_at, linux_int,
    "mount_fd", "", DIR_IN, linux_int,
    "handle",   "", DIR_IN, linux_file_handle_ptr,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(clock_adjtime, linux_int);
SYSCALL(syncfs, linux_int,
    "fd", "", DIR_IN, linux_int,
);
SYSCALL(sendmmsg, linux_int,
    "sockfd", "", DIR_IN, linux_int,
    "msgvec", "", DIR_IN, linux_mmsghdr_ptr,
    "vlen",   "", DIR_IN, linux_unsigned_int,
    "flags",  "", DIR_IN, linux_int,
);
SYSCALL(setns, linux_int,
    "fd",     "", DIR_IN, linux_int,
    "nstype", "", DIR_IN, linux_int,
);
SYSCALL(getcpu, linux_int);
SYSCALL(process_vm_readv, linux_ssize_t,
    "pid", "", DIR_IN, linux_pid_t,
);
SYSCALL(process_vm_writev, linux_ssize_t,
    "pid", "", DIR_IN, linux_pid_t,
);
SYSCALL(kcmp, linux_int,
    "pid1", "", DIR_IN, linux_pid_t,
    "pid2", "", DIR_IN, linux_pid_t,
    "type", "", DIR_IN, linux_int,
    "idx1", "", DIR_IN, linux_unsigned_long,
    "idx2", "", DIR_IN, linux_unsigned_long,
);
SYSCALL(finit_module, linux_int,
    "fd",           "", DIR_IN, linux_int,
    "param_values", "", DIR_IN, linux_char_ptr,
    "flags",        "", DIR_IN, linux_int,
);
SYSCALL(sched_setattr, linux_int,
    "pid",   "", DIR_IN, linux_pid_t,
    "attr",  "", DIR_IN, linux_sched_attr_ptr,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL(sched_getattr, linux_int,
    "pid",   "", DIR_IN, linux_pid_t,
    "attr",  "", DIR_IN, linux_sched_attr_ptr,
    "size",  "", DIR_IN, linux_unsigned_int,
    "flags", "", DIR_IN, linux_unsigned_int,
);
// filetracer
SYSCALL(renameat2, linux_int,
    "olddirfd", "", DIR_IN, linux_int,
    "oldpath",  "", DIR_IN, linux_char_ptr,
    "newdirfd", "", DIR_IN, linux_int,
    "newpath",  "", DIR_IN, linux_char_ptr,
    "flags",    "", DIR_IN, linux_unsigned_int,
);
// end filetracer
SYSCALL(seccomp, linux_int,
    "operation", "", DIR_IN, linux_unsigned_int,
    "flags",     "", DIR_IN, linux_unsigned_int,
    "args",      "", DIR_IN, linux_void_ptr,
);
SYSCALL(getrandom, linux_void,
    "buf",   "", DIR_IN, linux_void_ptr,
    "count", "", DIR_IN, linux_size_t,
    "flags", "", DIR_IN, linux_unsigned_int,
);
// filetracer
SYSCALL(memfd_create, linux_int,
    "name",  "", DIR_IN, linux_char_ptr,
    "flags", "", DIR_IN, linux_unsigned_int,
);
// end filetracer
SYSCALL(kexec_file_load, linux_int,
    "kernel_fd",   "", DIR_IN, linux_int,
    "initrd_fd",   "", DIR_IN, linux_int,
    "cmdline_len", "", DIR_IN, linux_unsigned_long,
    "cmdline",     "", DIR_IN, linux_char_ptr,
    "flags",       "",  DIR_IN, linux_unsigned_long,
);
// ebpfmon
SYSCALL(bpf, linux_int,
    "cmd",  "", DIR_IN, linux_int,
    "attr", "", DIR_IN, linux_bpf_attr_ptr,
    "size", "", DIR_IN, linux_unsigned_int,
);
// ebpfmon
SYSCALL(execveat, linux_void,
    "dfd",      "", DIR_IN, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "argv",     "", DIR_IN, linux_void_ptr, // char *[]
    "envp",     "", DIR_IN, linux_void_ptr, // char *[]
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL(userfaultfd, linux_int,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(membarrier, linux_int);
SYSCALL(mlock2, linux_int,
    "start", "", DIR_IN, linux_unsigned_long,
    "len",   "", DIR_IN, linux_size_t,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(copy_file_range, linux_int,
    "fd_in",   "", DIR_IN, linux_int,
    "off_in",  "", DIR_IN, linux_off64_t_ptr,
    "fd_out",  "", DIR_IN, linux_int,
    "off_out", "", DIR_IN, linux_off64_t_ptr,
    "len",     "", DIR_IN, linux_size_t,
    "flags",   "", DIR_IN, linux_unsigned_int,
);
SYSCALL(preadv2, linux_int,
    "fd",    "", DIR_IN, linux_unsigned_long,
    "vec",   "", DIR_IN, linux_iovec_ptr,
    "vlen",  "", DIR_IN, linux_unsigned_long,
    "pos_l", "", DIR_IN, linux_unsigned_long,
    "pos_h", "", DIR_IN, linux_unsigned_long,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(pwritev2, linux_int,
    "fd",    "", DIR_IN, linux_unsigned_long,
    "vec",   "", DIR_IN, linux_iovec_ptr,
    "vlen",  "", DIR_IN, linux_unsigned_long,
    "pos_l", "", DIR_IN, linux_unsigned_long,
    "pos_h", "", DIR_IN, linux_unsigned_long,
    "flags", "", DIR_IN, linux_int,
);
SYSCALL(pkey_mprotect, linux_int,
    "addr", "", DIR_IN, linux_void_ptr,
    "len",  "", DIR_IN, linux_size_t,
    "prot", "", DIR_IN, linux_int,
    "pkey", "", DIR_IN, linux_int,
);
SYSCALL(pkey_alloc, linux_int,
    "flags",         "", DIR_IN, linux_unsigned_int,
    "access_rights", "", DIR_IN, linux_unsigned_int,
);
SYSCALL(pkey_free, linux_int,
    "pkey", "", DIR_IN, linux_int,
);
SYSCALL(statx, linux_int,
    "dirfd",    "", DIR_IN, linux_int,
    "pathname", "", DIR_IN, linux_char_ptr,
    "flags",    "", DIR_IN, linux_int,
    "mask",     "", DIR_IN, linux_unsigned_int,
    "statxbuf", "", DIR_IN, linux_statx_ptr,
);

#pragma clang diagnostic pop

// In x86_64 order, not i386: the legacy hooks name the functions they hook from it.
// 32-bit syscalls are numbered by linux_syscalls_table_ia32.
static const syscall_t* linux_syscalls_table_x32[] =
{
    [0] = &read,
    [1] = &write,
    [2] = &open,
    [3] = &close,
    [4] = &stat,
    [5] = &fstat,
    [6] = &lstat,
    [7] = &poll,
    [8] = &lseek,
    [9] = &mmap,
    [10] = &mprotect,
    [11] = &munmap,
    [12] = &brk,
    [13] = &rt_sigaction,
    [14] = &rt_sigprocmask,
    [15] = &rt_sigreturn,
    [16] = &ioctl,
    [17] = &pread64,
    [18] = &pwrite64,
    [19] = &readv,
    [20] = &writev,
    [21] = &access,
    [22] = &pipe,
    [23] = &select,
    [24] = &sched_yield,
    [25] = &mremap,
    [26] = &msync,
    [27] = &mincore,
    [28] = &madvise,
    [29] = &shmget,
    [30] = &shmat,
    [31] = &shmctl,
    [32] = &dup,
    [33] = &dup2,
    [34] = &pause,
    [35] = &nanosleep,
    [36] = &getitimer,
    [37] = &alarm,
    [38] = &setitimer,
    [39] = &getpid,
    [40] = &sendfile64,
    [41] = &socket,
    [42] = &connect,
    [43] = &accept,
    [44] = &sendto,
    [45] = &recvfrom,
    [46] = &sendmsg,
    [47] = &recvmsg,
    [48] = &shutdown,
    [49] = &bind,
    [50] = &listen,
    [51] = &getsockname,
    [52] = &getpeername,
    [53] = &socketpair,
    [54] = &setsockopt,
    [55] = &getsockopt,
    [56] = &clone,
    [57] = &fork,
    [58] = &vfork,
    [59] = &execve,
    [60] = &exit,
    [61] = &wait4,
    [62] = &kill,
    [63] = &uname,
    [64] = &semget,
    [65] = &semop,
    [66] = &semctl,
    [67] = &shmdt,
    [68] = &msgget,
    [69] = &msgsnd,
    [70] = &msgrcv,
    [71] = &msgctl,
    [72] = &fcntl,
    [73] = &flock,
    [74] = &fsync,
    [75] = &fdatasync,
    [76] = &truncate,
    [77] = &ftruncate,
    [78] = &getdents,
    [79] = &getcwd,
    [80] = &chdir,
    [81] = &fchdir,
    [82] = &rename,
    [83] = &mkdir,
    [84] = &rmdir,
    [85] = &creat,
    [86] = &link,
    [87] = &unlink,
    [88] = &symlink,
    [89] = &readlink,
    [90] = &chmod,
    [91] = &fchmod,
    [92] = &chown,
    [93] = &fchown,
    [94] = &lchown,
    [95] = &umask,
    [96] = &gettimeofday,
    [97] = &getrlimit,
    [98] = &getrusage,
    [99] = &sysinfo,
    [100] = &times,
    [101] = &ptrace,
    [102] = &getuid,
    [103] = &syslog,
    [104] = &getgid,
    [105] = &setuid,
    [106] = &setgid,
    [107] = &geteuid,
    [108] = &getegid,
    [109] = &setpgid,
    [110] = &getppid,
    [111] = &getpgrp,
    [112] = &setsid,
    [113] = &setreuid,
    [114] = &setregid,
    [115] = &getgroups,
    [116] = &setgroups,
    [117] = &setresuid,
    [118] = &getresuid,
    [119] = &setresgid,
    [120] = &getresgid,
    [121] = &getpgid,
    [122] = &setfsuid,
    [123] = &setfsgid,
    [124] = &getsid,
    [125] = &capget,
    [126] = &capset,
    [127] = &rt_sigpending,
    [128] = &rt_sigtimedwait,
    [129] = &rt_sigqueueinfo,
    [130] = &rt_sigsuspend,
    [131] = &sigaltstack,
    [132] = &utime,
    [133] = &mknod,
    [134] = &uselib,
    [135] = &personality,
    [136] = &ustat,
    [137] = &statfs,
    [138] = &fstatfs,
    [139] = &sysfs,
    [140] = &getpriority,
    [141] = &setpriority,
    [142] = &sched_setparam,
    [143] = &sched_getparam,
    [144] = &sched_setscheduler,
    [145] = &sched_getscheduler,
    [146] = &sched_get_priority_max,
    [147] = &sched_get_priority_min,
    [148] = &sched_rr_get_interval,
    [149] = &mlock,
    [150] = &munlock,
    [151] = &mlockall,
    [152] = &munlockall,
    [153] = &vhangup,
    [154] = &modify_ldt,
    [155] = &pivot_root,
    [156] = &_sysctl,
    [157] = &prctl,
    [158] = &arch_prctl,
    [159] = &adjtimex,
    [160] = &setrlimit,
    [161] = &chroot,
    [162] = &sync,
    [163] = &acct,
    [164] = &settimeofday,
    [165] = &mount,
    [166] = &umount2,
    [167] = &swapon,
    [168] = &swapoff,
    [169] = &reboot,
    [170] = &sethostname,
    [171] = &setdomainname,
    [172] = &iopl,
    [173] = &ioperm,
    [174] = &create_module,
    [175] = &init_module,
    [176] = &delete_module,
    [177] = &get_kernel_syms,
    [178] = &query_module,
    [179] = &quotactl,
    [180] = &nfsservctl,
    [181] = &getpmsg,
    [182] = &putpmsg,
    [183] = &afs_syscall,
    [184] = &tuxcall,
    [185] = &security,
    [186] = &gettid,
    [187] = &readahead,
    [188] = &setxattr,
    [189] = &lsetxattr,
    [190] = &fsetxattr,
    [191] = &getxattr,
    [192] = &lgetxattr,
    [193] = &fgetxattr,
    [194] = &listxattr,
    [195] = &llistxattr,
    [196] = &flistxattr,
    [197] = &removexattr,
    [198] = &lremovexattr,
    [199] = &fremovexattr,
    [200] = &tkill,
    [201] = &time,
    [202] = &futex,
    [203] = &sched_setaffinity,
    [204] = &sched_getaffinity,
    [205] = &set_thread_area,
    [206] = &io_setup,
    [207] = &io_destroy,
    [208] = &io_getevents,
    [209] = &io_submit,
    [210] = &io_cancel,
    [211] = &get_thread_area,
    [212] = &lookup_dcookie,
    [213] = &epoll_create,
    [214] = &epoll_ctl_old,
    [215] = &epoll_wait_old,
    [216] = &remap_file_pages,
    [217] = &getdents64,
    [218] = &set_tid_address,
    [219] = &restart_syscall,
    [220] = &semtimedop,
    [221] = &fadvise64,
    [222] = &timer_create,
    [223] = &timer_settime,
    [224] = &timer_gettime,
    [225] = &timer_getoverrun,
    [226] = &timer_delete,
    [227] = &clock_settime,
    [228] = &clock_gettime,
    [229] = &clock_getres,
    [230] = &clock_nanosleep,
    [231] = &exit_group,
    [232] = &epoll_wait,
    [233] = &epoll_ctl,
    [234] = &tgkill,
    [235] = &utimes,
    [236] = &vserver,
    [237] = &mbind,
    [238] = &set_mempolicy,
    [239] = &get_mempolicy,
    [240] = &mq_open,
    [241] = &mq_unlink,
    [242] = &mq_timedsend,
    [243] = &mq_timedreceive,
    [244] = &mq_notify,
    [245] = &mq_getsetattr,
    [246] = &kexec_load,
    [247] = &waitid,
    [248] = &add_key,
    [249] = &request_key,
    [250] = &keyctl,
    [251] = &ioprio_set,
    [252] = &ioprio_get,
    [253] = &inotify_init,
    [254] = &inotify_add_watch,
    [255] = &inotify_rm_watch,
    [256] = &migrate_pages,
    [257] = &openat,
    [258] = &mkdirat,
    [259] = &mknodat,
    [260] = &fchownat,
    [261] = &futimesat,
    [262] = &newfstatat,
    [263] = &unlinkat,
    [264] = &renameat,
    [265] = &linkat,
    [266] = &symlinkat,
    [267] = &readlinkat,
    [268] = &fchmodat,
    [269] = &faccessat,
    [270] = &pselect6,
    [271] = &ppoll,
    [272] = &unshare,
    [273] = &set_robust_list,
    [274] = &get_robust_list,
    [275] = &splice,
    [276] = &tee,
    [277] = &sync_file_range,
    [278] = &vmsplice,
    [279] = &move_pages,
    [280] = &utimensat,
    [281] = &epoll_pwait,
    [282] = &signalfd,
    [283] = &timerfd_create,
    [284] = &eventfd,
    [285] = &fallocate,
    [286] = &timerfd_settime,
    [287] = &timerfd_gettime,
    [288] = &accept4,
    [289] = &signalfd4,
    [290] = &eventfd2,
    [291] = &epoll_create1,
    [292] = &dup3,
    [293] = &pipe2,
    [294] = &inotify_init1,
    [295] = &preadv,
    [296] = &pwritev,
    [297] = &rt_tgsigqueueinfo,
    [298] = &perf_event_open,
    [299] = &recvmmsg,
    [300] = &fanotify_init,
    [301] = &fanotify_mark,
    [302] = &prlimit64,
    [303] = &name_to_handle_at,
    [304] = &open_by_handle_at,
    [305] = &clock_adjtime,
    [306] = &syncfs,
    [307] = &sendmmsg,
    [308] = &setns,
    [309] = &getcpu,
    [310] = &process_vm_readv,
    [311] = &process_vm_writev,
    [312] = &kcmp,
    [313] = &finit_module,
    [314] = &sched_setattr,
    [315] = &sched_getattr,
    [316] = &renameat2,
    [317] = &seccomp,
    [318] = &getrandom,
    [319] = &memfd_create,
    [320] = &kexec_file_load,
    [321] = &bpf,
    [322] = &execveat,
    [323] = &userfaultfd,
    [324] = &membarrier,
    [325] = &mlock2,
    [326] = &copy_file_range,
    [327] = &preadv2,
    [328] = &pwritev2,
    [329] = &pkey_mprotect,
    [330] = &pkey_alloc,
    [331] = &pkey_free,
    [332] = &statx,
};

/* use separate table, because on x64 kernels stat, fstat, lstat syscalls are
   serviced by sys_newstat, sys_newfstat, sys_newlstat methods, respectively */
static const syscall_t* linux_syscalls_table_x64[] =
{
    [0] = &read,
    [1] = &write,
    [2] = &open,
    [3] = &close,
    [4] = &newstat,
    [5] = &newfstat,
    [6] = &newlstat,
    [7] = &poll,
    [8] = &lseek,
    [9] = &mmap,
    [10] = &mprotect,
    [11] = &munmap,
    [12] = &brk,
    [13] = &rt_sigaction,
    [14] = &rt_sigprocmask,
    [15] = &rt_sigreturn,
    [16] = &ioctl,
    [17] = &pread64,
    [18] = &pwrite64,
    [19] = &readv,
    [20] = &writev,
    [21] = &access,
    [22] = &pipe,
    [23] = &select,
    [24] = &sched_yield,
    [25] = &mremap,
    [26] = &msync,
    [27] = &mincore,
    [28] = &madvise,
    [29] = &shmget,
    [30] = &shmat,
    [31] = &shmctl,
    [32] = &dup,
    [33] = &dup2,
    [34] = &pause,
    [35] = &nanosleep,
    [36] = &getitimer,
    [37] = &alarm,
    [38] = &setitimer,
    [39] = &getpid,
    [40] = &sendfile64,
    [41] = &socket,
    [42] = &connect,
    [43] = &accept,
    [44] = &sendto,
    [45] = &recvfrom,
    [46] = &sendmsg,
    [47] = &recvmsg,
    [48] = &shutdown,
    [49] = &bind,
    [50] = &listen,
    [51] = &getsockname,
    [52] = &getpeername,
    [53] = &socketpair,
    [54] = &setsockopt,
    [55] = &getsockopt,
    [56] = &clone,
    [57] = &fork,
    [58] = &vfork,
    [59] = &execve,
    [60] = &exit,
    [61] = &wait4,
    [62] = &kill,
    [63] = &uname,
    [64] = &semget,
    [65] = &semop,
    [66] = &semctl,
    [67] = &shmdt,
    [68] = &msgget,
    [69] = &msgsnd,
    [70] = &msgrcv,
    [71] = &msgctl,
    [72] = &fcntl,
    [73] = &flock,
    [74] = &fsync,
    [75] = &fdatasync,
    [76] = &truncate,
    [77] = &ftruncate,
    [78] = &getdents,
    [79] = &getcwd,
    [80] = &chdir,
    [81] = &fchdir,
    [82] = &rename,
    [83] = &mkdir,
    [84] = &rmdir,
    [85] = &creat,
    [86] = &link,
    [87] = &unlink,
    [88] = &symlink,
    [89] = &readlink,
    [90] = &chmod,
    [91] = &fchmod,
    [92] = &chown,
    [93] = &fchown,
    [94] = &lchown,
    [95] = &umask,
    [96] = &gettimeofday,
    [97] = &getrlimit,
    [98] = &getrusage,
    [99] = &sysinfo,
    [100] = &times,
    [101] = &ptrace,
    [102] = &getuid,
    [103] = &syslog,
    [104] = &getgid,
    [105] = &setuid,
    [106] = &setgid,
    [107] = &geteuid,
    [108] = &getegid,
    [109] = &setpgid,
    [110] = &getppid,
    [111] = &getpgrp,
    [112] = &setsid,
    [113] = &setreuid,
    [114] = &setregid,
    [115] = &getgroups,
    [116] = &setgroups,
    [117] = &setresuid,
    [118] = &getresuid,
    [119] = &setresgid,
    [120] = &getresgid,
    [121] = &getpgid,
    [122] = &setfsuid,
    [123] = &setfsgid,
    [124] = &getsid,
    [125] = &capget,
    [126] = &capset,
    [127] = &rt_sigpending,
    [128] = &rt_sigtimedwait,
    [129] = &rt_sigqueueinfo,
    [130] = &rt_sigsuspend,
    [131] = &sigaltstack,
    [132] = &utime,
    [133] = &mknod,
    [134] = &uselib,
    [135] = &personality,
    [136] = &ustat,
    [137] = &statfs,
    [138] = &fstatfs,
    [139] = &sysfs,
    [140] = &getpriority,
    [141] = &setpriority,
    [142] = &sched_setparam,
    [143] = &sched_getparam,
    [144] = &sched_setscheduler,
    [145] = &sched_getscheduler,
    [146] = &sched_get_priority_max,
    [147] = &sched_get_priority_min,
    [148] = &sched_rr_get_interval,
    [149] = &mlock,
    [150] = &munlock,
    [151] = &mlockall,
    [152] = &munlockall,
    [153] = &vhangup,
    [154] = &modify_ldt,
    [155] = &pivot_root,
    [156] = &_sysctl,
    [157] = &prctl,
    [158] = &arch_prctl,
    [159] = &adjtimex,
    [160] = &setrlimit,
    [161] = &chroot,
    [162] = &sync,
    [163] = &acct,
    [164] = &settimeofday,
    [165] = &mount,
    [166] = &umount2,
    [167] = &swapon,
    [168] = &swapoff,
    [169] = &reboot,
    [170] = &sethostname,
    [171] = &setdomainname,
    [172] = &iopl,
    [173] = &ioperm,
    [174] = &create_module,
    [175] = &init_module,
    [176] = &delete_module,
    [177] = &get_kernel_syms,
    [178] = &query_module,
    [179] = &quotactl,
    [180] = &nfsservctl,
    [181] = &getpmsg,
    [182] = &putpmsg,
    [183] = &afs_syscall,
    [184] = &tuxcall,
    [185] = &security,
    [186] = &gettid,
    [187] = &readahead,
    [188] = &setxattr,
    [189] = &lsetxattr,
    [190] = &fsetxattr,
    [191] = &getxattr,
    [192] = &lgetxattr,
    [193] = &fgetxattr,
    [194] = &listxattr,
    [195] = &llistxattr,
    [196] = &flistxattr,
    [197] = &removexattr,
    [198] = &lremovexattr,
    [199] = &fremovexattr,
    [200] = &tkill,
    [201] = &time,
    [202] = &futex,
    [203] = &sched_setaffinity,
    [204] = &sched_getaffinity,
    [205] = &set_thread_area,
    [206] = &io_setup,
    [207] = &io_destroy,
    [208] = &io_getevents,
    [209] = &io_submit,
    [210] = &io_cancel,
    [211] = &get_thread_area,
    [212] = &lookup_dcookie,
    [213] = &epoll_create,
    [214] = &epoll_ctl_old,
    [215] = &epoll_wait_old,
    [216] = &remap_file_pages,
    [217] = &getdents64,
    [218] = &set_tid_address,
    [219] = &restart_syscall,
    [220] = &semtimedop,
    [221] = &fadvise64,
    [222] = &timer_create,
    [223] = &timer_settime,
    [224] = &timer_gettime,
    [225] = &timer_getoverrun,
    [226] = &timer_delete,
    [227] = &clock_settime,
    [228] = &clock_gettime,
    [229] = &clock_getres,
    [230] = &clock_nanosleep,
    [231] = &exit_group,
    [232] = &epoll_wait,
    [233] = &epoll_ctl,
    [234] = &tgkill,
    [235] = &utimes,
    [236] = &vserver,
    [237] = &mbind,
    [238] = &set_mempolicy,
    [239] = &get_mempolicy,
    [240] = &mq_open,
    [241] = &mq_unlink,
    [242] = &mq_timedsend,
    [243] = &mq_timedreceive,
    [244] = &mq_notify,
    [245] = &mq_getsetattr,
    [246] = &kexec_load,
    [247] = &waitid,
    [248] = &add_key,
    [249] = &request_key,
    [250] = &keyctl,
    [251] = &ioprio_set,
    [252] = &ioprio_get,
    [253] = &inotify_init,
    [254] = &inotify_add_watch,
    [255] = &inotify_rm_watch,
    [256] = &migrate_pages,
    [257] = &openat,
    [258] = &mkdirat,
    [259] = &mknodat,
    [260] = &fchownat,
    [261] = &futimesat,
    [262] = &newfstatat,
    [263] = &unlinkat,
    [264] = &renameat,
    [265] = &linkat,
    [266] = &symlinkat,
    [267] = &readlinkat,
    [268] = &fchmodat,
    [269] = &faccessat,
    [270] = &pselect6,
    [271] = &ppoll,
    [272] = &unshare,
    [273] = &set_robust_list,
    [274] = &get_robust_list,
    [275] = &splice,
    [276] = &tee,
    [277] = &sync_file_range,
    [278] = &vmsplice,
    [279] = &move_pages,
    [280] = &utimensat,
    [281] = &epoll_pwait,
    [282] = &signalfd,
    [283] = &timerfd_create,
    [284] = &eventfd,
    [285] = &fallocate,
    [286] = &timerfd_settime,
    [287] = &timerfd_gettime,
    [288] = &accept4,
    [289] = &signalfd4,
    [290] = &eventfd2,
    [291] = &epoll_create1,
    [292] = &dup3,
    [293] = &pipe2,
    [294] = &inotify_init1,
    [295] = &preadv,
    [296] = &pwritev,
    [297] = &rt_tgsigqueueinfo,
    [298] = &perf_event_open,
    [299] = &recvmmsg,
    [300] = &fanotify_init,
    [301] = &fanotify_mark,
    [302] = &prlimit64,
    [303] = &name_to_handle_at,
    [304] = &open_by_handle_at,
    [305] = &clock_adjtime,
    [306] = &syncfs,
    [307] = &sendmmsg,
    [308] = &setns,
    [309] = &getcpu,
    [310] = &process_vm_readv,
    [311] = &process_vm_writev,
    [312] = &kcmp,
    [313] = &finit_module,
    [314] = &sched_setattr,
    [315] = &sched_getattr,
    [316] = &renameat2,
    [317] = &seccomp,
    [318] = &getrandom,
    [319] = &memfd_create,
    [320] = &kexec_file_load,
    [321] = &bpf,
    [322] = &execveat,
    [323] = &userfaultfd,
    [324] = &membarrier,
    [325] = &mlock2,
    [326] = &copy_file_range,
    [327] = &preadv2,
    [328] = &pwritev2,
    [329] = &pkey_mprotect,
    [330] = &pkey_alloc,
    [331] = &pkey_free,
    [332] = &statx,
};

/*
 * The i386 syscalls, which 32-bit processes make on a 64-bit kernel, numbered
 * by the kernel's syscall_32.tbl -- unlike linux_syscalls_table_x32, which is
 * in x86_64 order. Numbers and names from syscall.sh/x86/syscalls.json, checked
 * against asm/unistd_32.h. A syscall whose registers carry the same arguments
 * as on x86_64 reuses that definition, so 32 and 64-bit traces print it alike.
 * These have their own, prefixed ia32_:
 * - the i386-only ones: socketcall, ipc, mmap2, stat64, the *32 uid calls...
 * - mmap (90) and select (82), which take one pointer to their arguments
 * - clone (120), whose last two arguments are the other way around
 * - the sys_ia32_* ones and fanotify_mark, which pass each 64-bit argument in
 *   two registers, low half first
 * - the ones newer than the x86_64 table above (io_pgetevents, rseq, 424 and
 *   up), whose arguments are the same on both: x64_definition has them for both
 */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmissing-braces"

SYSCALL_EX(ia32_waitpid, waitpid, linux_long,
    "pid",       "", DIR_IN, linux_pid_t,
    "stat_addr", "", DIR_IN, linux_int_ptr,
    "options",   "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_break, break, linux_long);
SYSCALL_EX(ia32_oldstat, oldstat, linux_long,
    "filename", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_umount, umount, linux_long,
    "name", "", DIR_IN, linux_char_ptr,
);
SYSCALL_EX(ia32_stime, stime, linux_long,
    "tptr", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_oldfstat, oldfstat, linux_long,
    "fd",      "", DIR_IN, linux_unsigned_int,
    "statbuf", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_stty, stty, linux_long);
SYSCALL_EX(ia32_gtty, gtty, linux_long);
SYSCALL_EX(ia32_nice, nice, linux_long,
    "increment", "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_ftime, ftime, linux_long);
SYSCALL_EX(ia32_prof, prof, linux_long);
SYSCALL_EX(ia32_signal, signal, linux_long,
    "sig",     "", DIR_IN, linux_int,
    "handler", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_lock, lock, linux_long);
SYSCALL_EX(ia32_mpx, mpx, linux_long);
SYSCALL_EX(ia32_ulimit, ulimit, linux_long);
SYSCALL_EX(ia32_oldolduname, oldolduname, linux_long,
    "name", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_sigaction, sigaction, linux_long,
    "sig",  "", DIR_IN, linux_int,
    "act",  "", DIR_IN, linux_void_ptr,
    "oact", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_sgetmask, sgetmask, linux_long);
SYSCALL_EX(ia32_ssetmask, ssetmask, linux_long,
    "newmask", "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_sigsuspend, sigsuspend, linux_long,
    "unused1", "", DIR_IN, linux_int,
    "unused2", "", DIR_IN, linux_int,
    "mask",    "", DIR_IN, linux_unsigned_long,
);
SYSCALL_EX(ia32_sigpending, sigpending, linux_long,
    "uset", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_select, select, linux_long,
    "arg", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_oldlstat, oldlstat, linux_long,
    "filename", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_readdir, readdir, linux_long,
    "fd",     "", DIR_IN, linux_unsigned_int,
    "dirent", "", DIR_IN, linux_void_ptr,
    "count",  "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_mmap, mmap, linux_long,
    "arg", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_profil, profil, linux_long);
SYSCALL_EX(ia32_socketcall, socketcall, linux_long,
    "call", "", DIR_IN, linux_int,
    "args", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_olduname, olduname, linux_long,
    "name", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_idle, idle, linux_long);
SYSCALL_EX(ia32_vm86old, vm86old, linux_long,
    "user_vm86", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_ipc, ipc, linux_long,
    "call",   "", DIR_IN, linux_unsigned_int,
    "first",  "", DIR_IN, linux_int,
    "second", "", DIR_IN, linux_unsigned_long,
    "third",  "", DIR_IN, linux_unsigned_long,
    "ptr",    "", DIR_IN, linux_void_ptr,
    "fifth",  "", DIR_IN, linux_long,
);
SYSCALL_EX(ia32_sigreturn, sigreturn, linux_long);
SYSCALL_EX(ia32_sigprocmask, sigprocmask, linux_long,
    "how",  "", DIR_IN, linux_int,
    "nset", "", DIR_IN, linux_void_ptr,
    "oset", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_bdflush, bdflush, linux_long,
    "func", "", DIR_IN, linux_int,
    "data", "", DIR_IN, linux_long,
);
SYSCALL_EX(ia32_llseek, _llseek, linux_long,
    "fd",          "", DIR_IN, linux_unsigned_int,
    "offset_high", "", DIR_IN, linux_unsigned_long,
    "offset_low",  "", DIR_IN, linux_unsigned_long,
    "result",      "", DIR_IN, linux_off64_t_ptr,
    "whence",      "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_newselect, _newselect, linux_long,
    "n",    "", DIR_IN, linux_int,
    "inp",  "", DIR_IN, linux_fd_set_ptr,
    "outp", "", DIR_IN, linux_fd_set_ptr,
    "exp",  "", DIR_IN, linux_fd_set_ptr,
    "tvp",  "", DIR_IN, linux_timeval_ptr,
);
SYSCALL_EX(ia32_vm86, vm86, linux_long,
    "cmd", "", DIR_IN, linux_unsigned_long,
    "arg", "", DIR_IN, linux_unsigned_long,
);
SYSCALL_EX(ia32_pread64, pread64, linux_long,
    "fd",     "", DIR_IN, linux_unsigned_int,
    "buf",    "", DIR_IN, linux_void_ptr,
    "count",  "", DIR_IN, linux_size_t,
    "pos_lo", "", DIR_IN, linux_unsigned_int,
    "pos_hi", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_pwrite64, pwrite64, linux_long,
    "fd",     "", DIR_IN, linux_unsigned_int,
    "buf",    "", DIR_IN, linux_void_ptr,
    "count",  "", DIR_IN, linux_size_t,
    "pos_lo", "", DIR_IN, linux_unsigned_int,
    "pos_hi", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_sendfile, sendfile, linux_long,
    "out_fd", "", DIR_IN, linux_int,
    "in_fd",  "", DIR_IN, linux_int,
    "offset", "", DIR_IN, linux_off_t_ptr,
    "count",  "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_ugetrlimit, ugetrlimit, linux_long,
    "resource", "", DIR_IN, linux_unsigned_int,
    "rlim",     "", DIR_IN, linux_rlimit_ptr,
);
SYSCALL_EX(ia32_mmap2, mmap2, linux_long,
    "addr",  "", DIR_IN, linux_unsigned_long,
    "len",   "", DIR_IN, linux_unsigned_long,
    "prot",  "", DIR_IN, linux_unsigned_long,
    "flags", "", DIR_IN, linux_unsigned_long,
    "fd",    "", DIR_IN, linux_unsigned_long,
    "pgoff", "", DIR_IN, linux_unsigned_long,
);
SYSCALL_EX(ia32_truncate64, truncate64, linux_long,
    "path",      "", DIR_IN, linux_char_ptr,
    "length_lo", "", DIR_IN, linux_unsigned_int,
    "length_hi", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_ftruncate64, ftruncate64, linux_long,
    "fd",        "", DIR_IN, linux_unsigned_int,
    "length_lo", "", DIR_IN, linux_unsigned_int,
    "length_hi", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_stat64, stat64, linux_long,
    "filename", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_lstat64, lstat64, linux_long,
    "filename", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_fstat64, fstat64, linux_long,
    "fd",      "", DIR_IN, linux_unsigned_long,
    "statbuf", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_lchown32, lchown32, linux_long,
    "filename", "", DIR_IN, linux_char_ptr,
    "user",     "", DIR_IN, linux_uid_t,
    "group",    "", DIR_IN, linux_gid_t,
);
SYSCALL_EX(ia32_getuid32, getuid32, linux_long);
SYSCALL_EX(ia32_getgid32, getgid32, linux_long);
SYSCALL_EX(ia32_geteuid32, geteuid32, linux_long);
SYSCALL_EX(ia32_getegid32, getegid32, linux_long);
SYSCALL_EX(ia32_setreuid32, setreuid32, linux_long,
    "ruid", "", DIR_IN, linux_uid_t,
    "euid", "", DIR_IN, linux_uid_t,
);
SYSCALL_EX(ia32_setregid32, setregid32, linux_long,
    "rgid", "", DIR_IN, linux_gid_t,
    "egid", "", DIR_IN, linux_gid_t,
);
SYSCALL_EX(ia32_getgroups32, getgroups32, linux_long,
    "gidsetsize", "", DIR_IN, linux_int,
    "grouplist",  "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_setgroups32, setgroups32, linux_long,
    "gidsetsize", "", DIR_IN, linux_int,
    "grouplist",  "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_fchown32, fchown32, linux_long,
    "fd",    "", DIR_IN, linux_unsigned_int,
    "user",  "", DIR_IN, linux_uid_t,
    "group", "", DIR_IN, linux_gid_t,
);
SYSCALL_EX(ia32_setresuid32, setresuid32, linux_long,
    "ruid", "", DIR_IN, linux_uid_t,
    "euid", "", DIR_IN, linux_uid_t,
    "suid", "", DIR_IN, linux_uid_t,
);
SYSCALL_EX(ia32_getresuid32, getresuid32, linux_long,
    "ruid", "", DIR_IN, linux_void_ptr,
    "euid", "", DIR_IN, linux_void_ptr,
    "suid", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_setresgid32, setresgid32, linux_long,
    "rgid", "", DIR_IN, linux_gid_t,
    "egid", "", DIR_IN, linux_gid_t,
    "sgid", "", DIR_IN, linux_gid_t,
);
SYSCALL_EX(ia32_getresgid32, getresgid32, linux_long,
    "rgid", "", DIR_IN, linux_void_ptr,
    "egid", "", DIR_IN, linux_void_ptr,
    "sgid", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_chown32, chown32, linux_long,
    "filename", "", DIR_IN, linux_char_ptr,
    "user",     "", DIR_IN, linux_uid_t,
    "group",    "", DIR_IN, linux_gid_t,
);
SYSCALL_EX(ia32_setuid32, setuid32, linux_long,
    "uid", "", DIR_IN, linux_uid_t,
);
SYSCALL_EX(ia32_setgid32, setgid32, linux_long,
    "gid", "", DIR_IN, linux_gid_t,
);
SYSCALL_EX(ia32_setfsuid32, setfsuid32, linux_long,
    "uid", "", DIR_IN, linux_uid_t,
);
SYSCALL_EX(ia32_setfsgid32, setfsgid32, linux_long,
    "gid", "", DIR_IN, linux_gid_t,
);
SYSCALL_EX(ia32_fcntl64, fcntl64, linux_long,
    "fd",  "", DIR_IN, linux_unsigned_int,
    "cmd", "", DIR_IN, linux_unsigned_int,
    "arg", "", DIR_IN, linux_unsigned_long,
);
SYSCALL_EX(ia32_readahead, readahead, linux_long,
    "fd",        "", DIR_IN, linux_int,
    "offset_lo", "", DIR_IN, linux_unsigned_int,
    "offset_hi", "", DIR_IN, linux_unsigned_int,
    "count",     "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_fadvise64, fadvise64, linux_long,
    "fd",        "", DIR_IN, linux_int,
    "offset_lo", "", DIR_IN, linux_unsigned_int,
    "offset_hi", "", DIR_IN, linux_unsigned_int,
    "len",       "", DIR_IN, linux_size_t,
    "advice",    "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_statfs64, statfs64, linux_long,
    "path", "", DIR_IN, linux_char_ptr,
    "sz",   "", DIR_IN, linux_size_t,
    "buf",  "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_fstatfs64, fstatfs64, linux_long,
    "fd",  "", DIR_IN, linux_unsigned_int,
    "sz",  "", DIR_IN, linux_size_t,
    "buf", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_fadvise64_64, fadvise64_64, linux_long,
    "fd",        "", DIR_IN, linux_int,
    "offset_lo", "", DIR_IN, linux_unsigned_int,
    "offset_hi", "", DIR_IN, linux_unsigned_int,
    "len_lo",    "", DIR_IN, linux_unsigned_int,
    "len_hi",    "", DIR_IN, linux_unsigned_int,
    "advice",    "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_fstatat64, fstatat64, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "statbuf",  "", DIR_IN, linux_void_ptr,
    "flag",     "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_sync_file_range, sync_file_range, linux_long,
    "fd",        "", DIR_IN, linux_int,
    "offset_lo", "", DIR_IN, linux_unsigned_int,
    "offset_hi", "", DIR_IN, linux_unsigned_int,
    "nbytes_lo", "", DIR_IN, linux_unsigned_int,
    "nbytes_hi", "", DIR_IN, linux_unsigned_int,
    "flags",     "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_fallocate, fallocate, linux_long,
    "fd",        "", DIR_IN, linux_int,
    "mode",      "", DIR_IN, linux_int,
    "offset_lo", "", DIR_IN, linux_unsigned_int,
    "offset_hi", "", DIR_IN, linux_unsigned_int,
    "len_lo",    "", DIR_IN, linux_unsigned_int,
    "len_hi",    "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_fanotify_mark, fanotify_mark, linux_long,
    "fanotify_fd", "", DIR_IN, linux_int,
    "flags",       "", DIR_IN, linux_unsigned_int,
    "mask_lo",     "", DIR_IN, linux_unsigned_int,
    "mask_hi",     "", DIR_IN, linux_unsigned_int,
    "fd",          "", DIR_IN, linux_int,
    "pathname",    "", DIR_IN, linux_char_ptr,
);
SYSCALL_EX(ia32_io_pgetevents, io_pgetevents, linux_long,
    "ctx_id",  "", DIR_IN, linux_unsigned_long,
    "min_nr",  "", DIR_IN, linux_long,
    "nr",      "", DIR_IN, linux_long,
    "events",  "", DIR_IN, linux_void_ptr,
    "timeout", "", DIR_IN, linux_timespec_ptr,
    "usig",    "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_rseq, rseq, linux_long,
    "rseq",     "", DIR_IN, linux_void_ptr,
    "rseq_len", "", DIR_IN, linux_unsigned_int,
    "flags",    "", DIR_IN, linux_int,
    "sig",      "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_clock_gettime64, clock_gettime64, linux_long,
    "which_clock", "", DIR_IN, linux_int,
    "tp",          "", DIR_IN, linux_timespec_ptr,
);
SYSCALL_EX(ia32_clock_settime64, clock_settime64, linux_long,
    "which_clock", "", DIR_IN, linux_int,
    "tp",          "", DIR_IN, linux_timespec_ptr,
);
SYSCALL_EX(ia32_clock_adjtime64, clock_adjtime64, linux_long,
    "which_clock", "", DIR_IN, linux_int,
    "tx",          "", DIR_IN, linux_timex_ptr,
);
SYSCALL_EX(ia32_clock_getres_time64, clock_getres_time64, linux_long,
    "which_clock", "", DIR_IN, linux_int,
    "tp",          "", DIR_IN, linux_timespec_ptr,
);
SYSCALL_EX(ia32_clock_nanosleep_time64, clock_nanosleep_time64, linux_long,
    "which_clock", "", DIR_IN, linux_int,
    "flags",       "", DIR_IN, linux_int,
    "rqtp",        "", DIR_IN, linux_timespec_ptr,
    "rmtp",        "", DIR_IN, linux_timespec_ptr,
);
SYSCALL_EX(ia32_timer_gettime64, timer_gettime64, linux_long,
    "timer_id", "", DIR_IN, linux_int,
    "setting",  "", DIR_IN, linux_itimerspec_ptr,
);
SYSCALL_EX(ia32_timer_settime64, timer_settime64, linux_long,
    "timer_id",    "", DIR_IN, linux_int,
    "flags",       "", DIR_IN, linux_int,
    "new_setting", "", DIR_IN, linux_itimerspec_ptr,
    "old_setting", "", DIR_IN, linux_itimerspec_ptr,
);
SYSCALL_EX(ia32_timerfd_gettime64, timerfd_gettime64, linux_long,
    "ufd",  "", DIR_IN, linux_int,
    "otmr", "", DIR_IN, linux_itimerspec_ptr,
);
SYSCALL_EX(ia32_timerfd_settime64, timerfd_settime64, linux_long,
    "ufd",   "", DIR_IN, linux_int,
    "flags", "", DIR_IN, linux_int,
    "utmr",  "", DIR_IN, linux_itimerspec_ptr,
    "otmr",  "", DIR_IN, linux_itimerspec_ptr,
);
SYSCALL_EX(ia32_utimensat_time64, utimensat_time64, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "utimes",   "", DIR_IN, linux_timespec_ptr,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_pselect6_time64, pselect6_time64, linux_long,
    "n",    "", DIR_IN, linux_int,
    "inp",  "", DIR_IN, linux_fd_set_ptr,
    "outp", "", DIR_IN, linux_fd_set_ptr,
    "exp",  "", DIR_IN, linux_fd_set_ptr,
    "tsp",  "", DIR_IN, linux_timespec_ptr,
    "sig",  "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_ppoll_time64, ppoll_time64, linux_long,
    "ufds",       "", DIR_IN, linux_pollfd_ptr,
    "nfds",       "", DIR_IN, linux_unsigned_int,
    "tsp",        "", DIR_IN, linux_timespec_ptr,
    "sigmask",    "", DIR_IN, linux_sigset_t_ptr,
    "sigsetsize", "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_io_pgetevents_time64, io_pgetevents_time64, linux_long,
    "ctx_id",  "", DIR_IN, linux_unsigned_long,
    "min_nr",  "", DIR_IN, linux_long,
    "nr",      "", DIR_IN, linux_long,
    "events",  "", DIR_IN, linux_void_ptr,
    "timeout", "", DIR_IN, linux_timespec_ptr,
    "usig",    "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_recvmmsg_time64, recvmmsg_time64, linux_long,
    "fd",      "", DIR_IN, linux_int,
    "mmsg",    "", DIR_IN, linux_mmsghdr_ptr,
    "vlen",    "", DIR_IN, linux_unsigned_int,
    "flags",   "", DIR_IN, linux_unsigned_int,
    "timeout", "", DIR_IN, linux_timespec_ptr,
);
SYSCALL_EX(ia32_mq_timedsend_time64, mq_timedsend_time64, linux_long,
    "mqdes",       "", DIR_IN, linux_int,
    "msg_ptr",     "", DIR_IN, linux_void_ptr,
    "msg_len",     "", DIR_IN, linux_size_t,
    "msg_prio",    "", DIR_IN, linux_unsigned_int,
    "abs_timeout", "", DIR_IN, linux_timespec_ptr,
);
SYSCALL_EX(ia32_mq_timedreceive_time64, mq_timedreceive_time64, linux_long,
    "mqdes",       "", DIR_IN, linux_int,
    "msg_ptr",     "", DIR_IN, linux_void_ptr,
    "msg_len",     "", DIR_IN, linux_size_t,
    "msg_prio",    "", DIR_IN, linux_void_ptr,
    "abs_timeout", "", DIR_IN, linux_timespec_ptr,
);
SYSCALL_EX(ia32_semtimedop_time64, semtimedop_time64, linux_long,
    "semid",   "", DIR_IN, linux_int,
    "sops",    "", DIR_IN, linux_sembuf_ptr,
    "nsops",   "", DIR_IN, linux_unsigned_int,
    "timeout", "", DIR_IN, linux_timespec_ptr,
);
SYSCALL_EX(ia32_rt_sigtimedwait_time64, rt_sigtimedwait_time64, linux_long,
    "uthese",     "", DIR_IN, linux_sigset_t_ptr,
    "uinfo",      "", DIR_IN, linux_void_ptr,
    "uts",        "", DIR_IN, linux_timespec_ptr,
    "sigsetsize", "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_futex_time64, futex_time64, linux_long,
    "uaddr",  "", DIR_IN, linux_void_ptr,
    "op",     "", DIR_IN, linux_int,
    "val",    "", DIR_IN, linux_unsigned_int,
    "utime",  "", DIR_IN, linux_timespec_ptr,
    "uaddr2", "", DIR_IN, linux_void_ptr,
    "val3",   "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_sched_rr_get_interval_time64, sched_rr_get_interval_time64, linux_long,
    "pid",      "", DIR_IN, linux_pid_t,
    "interval", "", DIR_IN, linux_timespec_ptr,
);
SYSCALL_EX(ia32_pidfd_send_signal, pidfd_send_signal, linux_long,
    "pidfd", "", DIR_IN, linux_int,
    "sig",   "", DIR_IN, linux_int,
    "info",  "", DIR_IN, linux_void_ptr,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_io_uring_setup, io_uring_setup, linux_long,
    "entries", "", DIR_IN, linux_unsigned_int,
    "p",       "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_io_uring_enter, io_uring_enter, linux_long,
    "fd",           "", DIR_IN, linux_unsigned_int,
    "to_submit",    "", DIR_IN, linux_unsigned_int,
    "min_complete", "", DIR_IN, linux_unsigned_int,
    "flags",        "", DIR_IN, linux_unsigned_int,
    "argp",         "", DIR_IN, linux_void_ptr,
    "argsz",        "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_io_uring_register, io_uring_register, linux_long,
    "fd",      "", DIR_IN, linux_unsigned_int,
    "op",      "", DIR_IN, linux_unsigned_int,
    "arg",     "", DIR_IN, linux_void_ptr,
    "nr_args", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_open_tree, open_tree, linux_long,
    "dfd",   "", DIR_IN, linux_int,
    "path",  "", DIR_IN, linux_char_ptr,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_move_mount, move_mount, linux_long,
    "from_dfd",  "", DIR_IN, linux_int,
    "from_path", "", DIR_IN, linux_char_ptr,
    "to_dfd",    "", DIR_IN, linux_int,
    "to_path",   "", DIR_IN, linux_char_ptr,
    "ms_flags",  "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_fsopen, fsopen, linux_long,
    "fs_name", "", DIR_IN, linux_char_ptr,
    "flags",   "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_fsconfig, fsconfig, linux_long,
    "fs_fd", "", DIR_IN, linux_int,
    "cmd",   "", DIR_IN, linux_unsigned_int,
    "key",   "", DIR_IN, linux_char_ptr,
    "value", "", DIR_IN, linux_void_ptr,
    "aux",   "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_fsmount, fsmount, linux_long,
    "fs_fd",    "", DIR_IN, linux_int,
    "flags",    "", DIR_IN, linux_unsigned_int,
    "ms_flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_fspick, fspick, linux_long,
    "dfd",   "", DIR_IN, linux_int,
    "path",  "", DIR_IN, linux_char_ptr,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_pidfd_open, pidfd_open, linux_long,
    "pid",   "", DIR_IN, linux_pid_t,
    "flags", "", DIR_IN, linux_unsigned_int,
);
// CONFIG_CLONE_BACKWARDS: tls before child_tidptr
SYSCALL_EX(ia32_clone, clone, linux_long,
    "clone_flags",   "", DIR_IN, linux_unsigned_long,
    "newsp",         "", DIR_IN, linux_unsigned_long,
    "parent_tidptr", "", DIR_IN, linux_int_ptr,
    "tls",           "", DIR_IN, linux_unsigned_long,
    "child_tidptr",  "", DIR_IN, linux_int_ptr,
);
SYSCALL_EX(ia32_clone3, clone3, linux_long,
    "uargs", "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_close_range, close_range, linux_long,
    "fd",     "", DIR_IN, linux_unsigned_int,
    "max_fd", "", DIR_IN, linux_unsigned_int,
    "flags",  "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_openat2, openat2, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "how",      "", DIR_IN, linux_void_ptr,
    "size",     "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_pidfd_getfd, pidfd_getfd, linux_long,
    "pidfd", "", DIR_IN, linux_int,
    "fd",    "", DIR_IN, linux_int,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_faccessat2, faccessat2, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "mode",     "", DIR_IN, linux_int,
    "flags",    "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_process_madvise, process_madvise, linux_long,
    "pidfd",    "", DIR_IN, linux_int,
    "vec",      "", DIR_IN, linux_iovec_ptr,
    "vlen",     "", DIR_IN, linux_size_t,
    "behavior", "", DIR_IN, linux_int,
    "flags",    "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_epoll_pwait2, epoll_pwait2, linux_long,
    "epfd",       "", DIR_IN, linux_int,
    "events",     "", DIR_IN, linux_void_ptr,
    "maxevents",  "", DIR_IN, linux_int,
    "timeout",    "", DIR_IN, linux_timespec_ptr,
    "sigmask",    "", DIR_IN, linux_sigset_t_ptr,
    "sigsetsize", "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_mount_setattr, mount_setattr, linux_long,
    "dfd",   "", DIR_IN, linux_int,
    "path",  "", DIR_IN, linux_char_ptr,
    "flags", "", DIR_IN, linux_unsigned_int,
    "uattr", "", DIR_IN, linux_void_ptr,
    "usize", "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_quotactl_fd, quotactl_fd, linux_long,
    "fd",   "", DIR_IN, linux_unsigned_int,
    "cmd",  "", DIR_IN, linux_unsigned_int,
    "id",   "", DIR_IN, linux_int,
    "addr", "", DIR_IN, linux_void_ptr,
);
SYSCALL_EX(ia32_landlock_create_ruleset, landlock_create_ruleset, linux_long,
    "attr",  "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_size_t,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_landlock_add_rule, landlock_add_rule, linux_long,
    "ruleset_fd", "", DIR_IN, linux_int,
    "rule_type",  "", DIR_IN, linux_int,
    "rule_attr",  "", DIR_IN, linux_void_ptr,
    "flags",      "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_landlock_restrict_self, landlock_restrict_self, linux_long,
    "ruleset_fd", "", DIR_IN, linux_int,
    "flags",      "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_memfd_secret, memfd_secret, linux_long,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_process_mrelease, process_mrelease, linux_long,
    "pidfd", "", DIR_IN, linux_int,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_futex_waitv, futex_waitv, linux_long,
    "waiters",    "", DIR_IN, linux_void_ptr,
    "nr_futexes", "", DIR_IN, linux_unsigned_int,
    "flags",      "", DIR_IN, linux_unsigned_int,
    "timeout",    "", DIR_IN, linux_timespec_ptr,
    "clockid",    "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_set_mempolicy_home_node, set_mempolicy_home_node, linux_long,
    "start",     "", DIR_IN, linux_unsigned_long,
    "len",       "", DIR_IN, linux_unsigned_long,
    "home_node", "", DIR_IN, linux_unsigned_long,
    "flags",     "", DIR_IN, linux_unsigned_long,
);
SYSCALL_EX(ia32_cachestat, cachestat, linux_long,
    "fd",          "", DIR_IN, linux_unsigned_int,
    "cstat_range", "", DIR_IN, linux_void_ptr,
    "cstat",       "", DIR_IN, linux_void_ptr,
    "flags",       "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_fchmodat2, fchmodat2, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "mode",     "", DIR_IN, linux_mode_t,
    "flags",    "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_map_shadow_stack, map_shadow_stack, linux_long,
    "addr",  "", DIR_IN, linux_unsigned_long,
    "size",  "", DIR_IN, linux_unsigned_long,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_futex_wake, futex_wake, linux_long,
    "uaddr", "", DIR_IN, linux_void_ptr,
    "mask",  "", DIR_IN, linux_unsigned_long,
    "nr",    "", DIR_IN, linux_int,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_futex_wait, futex_wait, linux_long,
    "uaddr",    "", DIR_IN, linux_void_ptr,
    "val",      "", DIR_IN, linux_unsigned_long,
    "mask",     "", DIR_IN, linux_unsigned_long,
    "flags",    "", DIR_IN, linux_unsigned_int,
    "timespec", "", DIR_IN, linux_timespec_ptr,
    "clockid",  "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_futex_requeue, futex_requeue, linux_long,
    "waiters",    "", DIR_IN, linux_void_ptr,
    "flags",      "", DIR_IN, linux_unsigned_int,
    "nr_wake",    "", DIR_IN, linux_int,
    "nr_requeue", "", DIR_IN, linux_int,
);
SYSCALL_EX(ia32_statmount, statmount, linux_long,
    "req",     "", DIR_IN, linux_void_ptr,
    "buf",     "", DIR_IN, linux_void_ptr,
    "bufsize", "", DIR_IN, linux_size_t,
    "flags",   "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_listmount, listmount, linux_long,
    "req",        "", DIR_IN, linux_void_ptr,
    "mnt_ids",    "", DIR_IN, linux_void_ptr,
    "nr_mnt_ids", "", DIR_IN, linux_size_t,
    "flags",      "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_lsm_get_self_attr, lsm_get_self_attr, linux_long,
    "attr",  "", DIR_IN, linux_unsigned_int,
    "ctx",   "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_void_ptr,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_lsm_set_self_attr, lsm_set_self_attr, linux_long,
    "attr",  "", DIR_IN, linux_unsigned_int,
    "ctx",   "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_unsigned_int,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_lsm_list_modules, lsm_list_modules, linux_long,
    "ids",   "", DIR_IN, linux_void_ptr,
    "size",  "", DIR_IN, linux_void_ptr,
    "flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_mseal, mseal, linux_long,
    "start", "", DIR_IN, linux_unsigned_long,
    "len",   "", DIR_IN, linux_size_t,
    "flags", "", DIR_IN, linux_unsigned_long,
);
SYSCALL_EX(ia32_setxattrat, setxattrat, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "path",     "", DIR_IN, linux_char_ptr,
    "at_flags", "", DIR_IN, linux_unsigned_int,
    "name",     "", DIR_IN, linux_char_ptr,
    "args",     "", DIR_IN, linux_void_ptr,
    "size",     "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_getxattrat, getxattrat, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "path",     "", DIR_IN, linux_char_ptr,
    "at_flags", "", DIR_IN, linux_unsigned_int,
    "name",     "", DIR_IN, linux_char_ptr,
    "args",     "", DIR_IN, linux_void_ptr,
    "size",     "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_listxattrat, listxattrat, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "path",     "", DIR_IN, linux_char_ptr,
    "at_flags", "", DIR_IN, linux_unsigned_int,
    "list",     "", DIR_IN, linux_void_ptr,
    "size",     "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_removexattrat, removexattrat, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "path",     "", DIR_IN, linux_char_ptr,
    "at_flags", "", DIR_IN, linux_unsigned_int,
    "name",     "", DIR_IN, linux_char_ptr,
);
SYSCALL_EX(ia32_open_tree_attr, open_tree_attr, linux_long,
    "dfd",   "", DIR_IN, linux_int,
    "path",  "", DIR_IN, linux_char_ptr,
    "flags", "", DIR_IN, linux_unsigned_int,
    "uattr", "", DIR_IN, linux_void_ptr,
    "usize", "", DIR_IN, linux_size_t,
);
SYSCALL_EX(ia32_file_getattr, file_getattr, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "attr",     "", DIR_IN, linux_void_ptr,
    "usize",    "", DIR_IN, linux_size_t,
    "at_flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_file_setattr, file_setattr, linux_long,
    "dfd",      "", DIR_IN, linux_int,
    "filename", "", DIR_IN, linux_char_ptr,
    "attr",     "", DIR_IN, linux_void_ptr,
    "usize",    "", DIR_IN, linux_size_t,
    "at_flags", "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_listns, listns, linux_long,
    "req",       "", DIR_IN, linux_void_ptr,
    "ns_ids",    "", DIR_IN, linux_void_ptr,
    "nr_ns_ids", "", DIR_IN, linux_size_t,
    "flags",     "", DIR_IN, linux_unsigned_int,
);
SYSCALL_EX(ia32_rseq_slice_yield, rseq_slice_yield, linux_long);
SYSCALL_EX(ia32_fchroot, fchroot, linux_long,
    "fd",    "", DIR_IN, linux_int,
    "flags", "", DIR_IN, linux_unsigned_int,
);

#pragma clang diagnostic pop

static const syscall_t* linux_syscalls_table_ia32[] =
{
    [0] = &restart_syscall,
    [1] = &exit,
    [2] = &fork,
    [3] = &read,
    [4] = &write,
    [5] = &open,
    [6] = &close,
    [7] = &ia32_waitpid,
    [8] = &creat,
    [9] = &link,
    [10] = &unlink,
    [11] = &execve,
    [12] = &chdir,
    [13] = &time,
    [14] = &mknod,
    [15] = &chmod,
    [16] = &lchown,
    [17] = &ia32_break,
    [18] = &ia32_oldstat,
    [19] = &lseek,
    [20] = &getpid,
    [21] = &mount,
    [22] = &ia32_umount,
    [23] = &setuid,
    [24] = &getuid,
    [25] = &ia32_stime,
    [26] = &ptrace,
    [27] = &alarm,
    [28] = &ia32_oldfstat,
    [29] = &pause,
    [30] = &utime,
    [31] = &ia32_stty,
    [32] = &ia32_gtty,
    [33] = &access,
    [34] = &ia32_nice,
    [35] = &ia32_ftime,
    [36] = &sync,
    [37] = &kill,
    [38] = &rename,
    [39] = &mkdir,
    [40] = &rmdir,
    [41] = &dup,
    [42] = &pipe,
    [43] = &times,
    [44] = &ia32_prof,
    [45] = &brk,
    [46] = &setgid,
    [47] = &getgid,
    [48] = &ia32_signal,
    [49] = &geteuid,
    [50] = &getegid,
    [51] = &acct,
    [52] = &umount2,
    [53] = &ia32_lock,
    [54] = &ioctl,
    [55] = &fcntl,
    [56] = &ia32_mpx,
    [57] = &setpgid,
    [58] = &ia32_ulimit,
    [59] = &ia32_oldolduname,
    [60] = &umask,
    [61] = &chroot,
    [62] = &ustat,
    [63] = &dup2,
    [64] = &getppid,
    [65] = &getpgrp,
    [66] = &setsid,
    [67] = &ia32_sigaction,
    [68] = &ia32_sgetmask,
    [69] = &ia32_ssetmask,
    [70] = &setreuid,
    [71] = &setregid,
    [72] = &ia32_sigsuspend,
    [73] = &ia32_sigpending,
    [74] = &sethostname,
    [75] = &setrlimit,
    [76] = &getrlimit,
    [77] = &getrusage,
    [78] = &gettimeofday,
    [79] = &settimeofday,
    [80] = &getgroups,
    [81] = &setgroups,
    [82] = &ia32_select,
    [83] = &symlink,
    [84] = &ia32_oldlstat,
    [85] = &readlink,
    [86] = &uselib,
    [87] = &swapon,
    [88] = &reboot,
    [89] = &ia32_readdir,
    [90] = &ia32_mmap,
    [91] = &munmap,
    [92] = &truncate,
    [93] = &ftruncate,
    [94] = &fchmod,
    [95] = &fchown,
    [96] = &getpriority,
    [97] = &setpriority,
    [98] = &ia32_profil,
    [99] = &statfs,
    [100] = &fstatfs,
    [101] = &ioperm,
    [102] = &ia32_socketcall,
    [103] = &syslog,
    [104] = &setitimer,
    [105] = &getitimer,
    [106] = &newstat,
    [107] = &newlstat,
    [108] = &newfstat,
    [109] = &ia32_olduname,
    [110] = &iopl,
    [111] = &vhangup,
    [112] = &ia32_idle,
    [113] = &ia32_vm86old,
    [114] = &wait4,
    [115] = &swapoff,
    [116] = &sysinfo,
    [117] = &ia32_ipc,
    [118] = &fsync,
    [119] = &ia32_sigreturn,
    [120] = &ia32_clone,
    [121] = &setdomainname,
    [122] = &uname,
    [123] = &modify_ldt,
    [124] = &adjtimex,
    [125] = &mprotect,
    [126] = &ia32_sigprocmask,
    [127] = &create_module,
    [128] = &init_module,
    [129] = &delete_module,
    [130] = &get_kernel_syms,
    [131] = &quotactl,
    [132] = &getpgid,
    [133] = &fchdir,
    [134] = &ia32_bdflush,
    [135] = &sysfs,
    [136] = &personality,
    [137] = &afs_syscall,
    [138] = &setfsuid,
    [139] = &setfsgid,
    [140] = &ia32_llseek,
    [141] = &getdents,
    [142] = &ia32_newselect,
    [143] = &flock,
    [144] = &msync,
    [145] = &readv,
    [146] = &writev,
    [147] = &getsid,
    [148] = &fdatasync,
    [149] = &_sysctl,
    [150] = &mlock,
    [151] = &munlock,
    [152] = &mlockall,
    [153] = &munlockall,
    [154] = &sched_setparam,
    [155] = &sched_getparam,
    [156] = &sched_setscheduler,
    [157] = &sched_getscheduler,
    [158] = &sched_yield,
    [159] = &sched_get_priority_max,
    [160] = &sched_get_priority_min,
    [161] = &sched_rr_get_interval,
    [162] = &nanosleep,
    [163] = &mremap,
    [164] = &setresuid,
    [165] = &getresuid,
    [166] = &ia32_vm86,
    [167] = &query_module,
    [168] = &poll,
    [169] = &nfsservctl,
    [170] = &setresgid,
    [171] = &getresgid,
    [172] = &prctl,
    [173] = &rt_sigreturn,
    [174] = &rt_sigaction,
    [175] = &rt_sigprocmask,
    [176] = &rt_sigpending,
    [177] = &rt_sigtimedwait,
    [178] = &rt_sigqueueinfo,
    [179] = &rt_sigsuspend,
    [180] = &ia32_pread64,
    [181] = &ia32_pwrite64,
    [182] = &chown,
    [183] = &getcwd,
    [184] = &capget,
    [185] = &capset,
    [186] = &sigaltstack,
    [187] = &ia32_sendfile,
    [188] = &getpmsg,
    [189] = &putpmsg,
    [190] = &vfork,
    [191] = &ia32_ugetrlimit,
    [192] = &ia32_mmap2,
    [193] = &ia32_truncate64,
    [194] = &ia32_ftruncate64,
    [195] = &ia32_stat64,
    [196] = &ia32_lstat64,
    [197] = &ia32_fstat64,
    [198] = &ia32_lchown32,
    [199] = &ia32_getuid32,
    [200] = &ia32_getgid32,
    [201] = &ia32_geteuid32,
    [202] = &ia32_getegid32,
    [203] = &ia32_setreuid32,
    [204] = &ia32_setregid32,
    [205] = &ia32_getgroups32,
    [206] = &ia32_setgroups32,
    [207] = &ia32_fchown32,
    [208] = &ia32_setresuid32,
    [209] = &ia32_getresuid32,
    [210] = &ia32_setresgid32,
    [211] = &ia32_getresgid32,
    [212] = &ia32_chown32,
    [213] = &ia32_setuid32,
    [214] = &ia32_setgid32,
    [215] = &ia32_setfsuid32,
    [216] = &ia32_setfsgid32,
    [217] = &pivot_root,
    [218] = &mincore,
    [219] = &madvise,
    [220] = &getdents64,
    [221] = &ia32_fcntl64,
    [224] = &gettid,
    [225] = &ia32_readahead,
    [226] = &setxattr,
    [227] = &lsetxattr,
    [228] = &fsetxattr,
    [229] = &getxattr,
    [230] = &lgetxattr,
    [231] = &fgetxattr,
    [232] = &listxattr,
    [233] = &llistxattr,
    [234] = &flistxattr,
    [235] = &removexattr,
    [236] = &lremovexattr,
    [237] = &fremovexattr,
    [238] = &tkill,
    [239] = &sendfile64,
    [240] = &futex,
    [241] = &sched_setaffinity,
    [242] = &sched_getaffinity,
    [243] = &set_thread_area,
    [244] = &get_thread_area,
    [245] = &io_setup,
    [246] = &io_destroy,
    [247] = &io_getevents,
    [248] = &io_submit,
    [249] = &io_cancel,
    [250] = &ia32_fadvise64,
    [252] = &exit_group,
    [253] = &lookup_dcookie,
    [254] = &epoll_create,
    [255] = &epoll_ctl,
    [256] = &epoll_wait,
    [257] = &remap_file_pages,
    [258] = &set_tid_address,
    [259] = &timer_create,
    [260] = &timer_settime,
    [261] = &timer_gettime,
    [262] = &timer_getoverrun,
    [263] = &timer_delete,
    [264] = &clock_settime,
    [265] = &clock_gettime,
    [266] = &clock_getres,
    [267] = &clock_nanosleep,
    [268] = &ia32_statfs64,
    [269] = &ia32_fstatfs64,
    [270] = &tgkill,
    [271] = &utimes,
    [272] = &ia32_fadvise64_64,
    [273] = &vserver,
    [274] = &mbind,
    [275] = &get_mempolicy,
    [276] = &set_mempolicy,
    [277] = &mq_open,
    [278] = &mq_unlink,
    [279] = &mq_timedsend,
    [280] = &mq_timedreceive,
    [281] = &mq_notify,
    [282] = &mq_getsetattr,
    [283] = &kexec_load,
    [284] = &waitid,
    [286] = &add_key,
    [287] = &request_key,
    [288] = &keyctl,
    [289] = &ioprio_set,
    [290] = &ioprio_get,
    [291] = &inotify_init,
    [292] = &inotify_add_watch,
    [293] = &inotify_rm_watch,
    [294] = &migrate_pages,
    [295] = &openat,
    [296] = &mkdirat,
    [297] = &mknodat,
    [298] = &fchownat,
    [299] = &futimesat,
    [300] = &ia32_fstatat64,
    [301] = &unlinkat,
    [302] = &renameat,
    [303] = &linkat,
    [304] = &symlinkat,
    [305] = &readlinkat,
    [306] = &fchmodat,
    [307] = &faccessat,
    [308] = &pselect6,
    [309] = &ppoll,
    [310] = &unshare,
    [311] = &set_robust_list,
    [312] = &get_robust_list,
    [313] = &splice,
    [314] = &ia32_sync_file_range,
    [315] = &tee,
    [316] = &vmsplice,
    [317] = &move_pages,
    [318] = &getcpu,
    [319] = &epoll_pwait,
    [320] = &utimensat,
    [321] = &signalfd,
    [322] = &timerfd_create,
    [323] = &eventfd,
    [324] = &ia32_fallocate,
    [325] = &timerfd_settime,
    [326] = &timerfd_gettime,
    [327] = &signalfd4,
    [328] = &eventfd2,
    [329] = &epoll_create1,
    [330] = &dup3,
    [331] = &pipe2,
    [332] = &inotify_init1,
    [333] = &preadv,
    [334] = &pwritev,
    [335] = &rt_tgsigqueueinfo,
    [336] = &perf_event_open,
    [337] = &recvmmsg,
    [338] = &fanotify_init,
    [339] = &ia32_fanotify_mark,
    [340] = &prlimit64,
    [341] = &name_to_handle_at,
    [342] = &open_by_handle_at,
    [343] = &clock_adjtime,
    [344] = &syncfs,
    [345] = &sendmmsg,
    [346] = &setns,
    [347] = &process_vm_readv,
    [348] = &process_vm_writev,
    [349] = &kcmp,
    [350] = &finit_module,
    [351] = &sched_setattr,
    [352] = &sched_getattr,
    [353] = &renameat2,
    [354] = &seccomp,
    [355] = &getrandom,
    [356] = &memfd_create,
    [357] = &bpf,
    [358] = &execveat,
    [359] = &socket,
    [360] = &socketpair,
    [361] = &bind,
    [362] = &connect,
    [363] = &listen,
    [364] = &accept4,
    [365] = &getsockopt,
    [366] = &setsockopt,
    [367] = &getsockname,
    [368] = &getpeername,
    [369] = &sendto,
    [370] = &sendmsg,
    [371] = &recvfrom,
    [372] = &recvmsg,
    [373] = &shutdown,
    [374] = &userfaultfd,
    [375] = &membarrier,
    [376] = &mlock2,
    [377] = &copy_file_range,
    [378] = &preadv2,
    [379] = &pwritev2,
    [380] = &pkey_mprotect,
    [381] = &pkey_alloc,
    [382] = &pkey_free,
    [383] = &statx,
    [384] = &arch_prctl,
    [385] = &ia32_io_pgetevents,
    [386] = &ia32_rseq,
    [393] = &semget,
    [394] = &semctl,
    [395] = &shmget,
    [396] = &shmctl,
    [397] = &shmat,
    [398] = &shmdt,
    [399] = &msgget,
    [400] = &msgsnd,
    [401] = &msgrcv,
    [402] = &msgctl,
    [403] = &ia32_clock_gettime64,
    [404] = &ia32_clock_settime64,
    [405] = &ia32_clock_adjtime64,
    [406] = &ia32_clock_getres_time64,
    [407] = &ia32_clock_nanosleep_time64,
    [408] = &ia32_timer_gettime64,
    [409] = &ia32_timer_settime64,
    [410] = &ia32_timerfd_gettime64,
    [411] = &ia32_timerfd_settime64,
    [412] = &ia32_utimensat_time64,
    [413] = &ia32_pselect6_time64,
    [414] = &ia32_ppoll_time64,
    [416] = &ia32_io_pgetevents_time64,
    [417] = &ia32_recvmmsg_time64,
    [418] = &ia32_mq_timedsend_time64,
    [419] = &ia32_mq_timedreceive_time64,
    [420] = &ia32_semtimedop_time64,
    [421] = &ia32_rt_sigtimedwait_time64,
    [422] = &ia32_futex_time64,
    [423] = &ia32_sched_rr_get_interval_time64,
    [424] = &ia32_pidfd_send_signal,
    [425] = &ia32_io_uring_setup,
    [426] = &ia32_io_uring_enter,
    [427] = &ia32_io_uring_register,
    [428] = &ia32_open_tree,
    [429] = &ia32_move_mount,
    [430] = &ia32_fsopen,
    [431] = &ia32_fsconfig,
    [432] = &ia32_fsmount,
    [433] = &ia32_fspick,
    [434] = &ia32_pidfd_open,
    [435] = &ia32_clone3,
    [436] = &ia32_close_range,
    [437] = &ia32_openat2,
    [438] = &ia32_pidfd_getfd,
    [439] = &ia32_faccessat2,
    [440] = &ia32_process_madvise,
    [441] = &ia32_epoll_pwait2,
    [442] = &ia32_mount_setattr,
    [443] = &ia32_quotactl_fd,
    [444] = &ia32_landlock_create_ruleset,
    [445] = &ia32_landlock_add_rule,
    [446] = &ia32_landlock_restrict_self,
    [447] = &ia32_memfd_secret,
    [448] = &ia32_process_mrelease,
    [449] = &ia32_futex_waitv,
    [450] = &ia32_set_mempolicy_home_node,
    [451] = &ia32_cachestat,
    [452] = &ia32_fchmodat2,
    [453] = &ia32_map_shadow_stack,
    [454] = &ia32_futex_wake,
    [455] = &ia32_futex_wait,
    [456] = &ia32_futex_requeue,
    [457] = &ia32_statmount,
    [458] = &ia32_listmount,
    [459] = &ia32_lsm_get_self_attr,
    [460] = &ia32_lsm_set_self_attr,
    [461] = &ia32_lsm_list_modules,
    [462] = &ia32_mseal,
    [463] = &ia32_setxattrat,
    [464] = &ia32_getxattrat,
    [465] = &ia32_listxattrat,
    [466] = &ia32_removexattrat,
    [467] = &ia32_open_tree_attr,
    [468] = &ia32_file_getattr,
    [469] = &ia32_file_setattr,
    [470] = &ia32_listns,
    [471] = &ia32_rseq_slice_yield,
    [472] = &ia32_fchroot,
};

// The actual max depends on the arch and actual kernel version
#define NUM_SYSCALLS_LINUX_X32 sizeof(linuxsc::linux_syscalls_table_x32)/sizeof(syscall_t*)
#define NUM_SYSCALLS_LINUX_X64 sizeof(linuxsc::linux_syscalls_table_x64)/sizeof(syscall_t*)
#define NUM_SYSCALLS_LINUX_IA32 sizeof(linuxsc::linux_syscalls_table_ia32)/sizeof(syscall_t*)

// Internal, as the tables are: a definition is compared by its address, which each source has its own of
static inline const syscall_t* ia32_definition(uint64_t nr)
{
    return nr < NUM_SYSCALLS_LINUX_IA32 ? linux_syscalls_table_ia32[nr] : nullptr;
}

// The definition of an x86-64 number, which the table above has up to statx. The numbers after it
// are 333, 334 and, a new call having one number on every architecture since, those from 424.
static inline const syscall_t* x64_definition(uint64_t nr)
{
    if (nr < NUM_SYSCALLS_LINUX_X64)
        return linux_syscalls_table_x64[nr];
    if (nr == 333)
        return &ia32_io_pgetevents;
    if (nr == 334)
        return &ia32_rseq;
    return nr >= 424 ? ia32_definition(nr) : nullptr;
}

}

}
#endif // SYSCALLS_LINUX_H
