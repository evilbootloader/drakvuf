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

#ifndef FILETRACER_LINUX_H
#define FILETRACER_LINUX_H

#include "plugins/plugins_ex.h"
#include "plugins/helpers/linux_tracer_stop.h"
#include "plugins/helpers/return_tracker.h"
#include "private.h"
#include "linux_names.h"

using namespace filetracer_ns;

class linux_filetracer : public pluginex
{
public:
    std::array<size_t, __LINUX_OFFSET_MAX> offsets;
    std::array<size_t, __PT_REGS_MAX> regs;

    /* Hooks */
    // Unified syscall hook (modern kernels 6.x+)
    std::unique_ptr<libhook::SyscallHook> syscall_hook;
    // The same for 32-bit processes, which do not go through do_syscall_64
    std::unique_ptr<libhook::SyscallHook> compat_syscall_hook;

    // Legacy VFS hooks (older kernels)
    // File operations hooks
    std::unique_ptr<libhook::SyscallHook> open_file_hook;
    std::unique_ptr<libhook::SyscallHook> read_file_hook;
    std::unique_ptr<libhook::SyscallHook> write_file_hook;
    std::unique_ptr<libhook::SyscallHook> close_file_hook;
    std::unique_ptr<libhook::SyscallHook> llseek_file_hook;
    std::unique_ptr<libhook::SyscallHook> memfd_create_file_hook;
    std::unique_ptr<libhook::SyscallHook> mknod_file_hook;
    std::unique_ptr<libhook::SyscallHook> rename_file_hook;
    std::unique_ptr<libhook::SyscallHook> truncate_file_hook;
    std::unique_ptr<libhook::SyscallHook> allocate_file_hook;
    // File attributes change hooks
    std::unique_ptr<libhook::SyscallHook> chmod_file_hook;
    std::unique_ptr<libhook::SyscallHook> chown_file_hook;
    std::unique_ptr<libhook::SyscallHook> utimes_file_hook;
    std::unique_ptr<libhook::SyscallHook> access_file_hook;
    // Directory operations hooks
    std::unique_ptr<libhook::SyscallHook> mkdir_hook;
    std::unique_ptr<libhook::SyscallHook> rmdir_hook;
    std::unique_ptr<libhook::SyscallHook> chdir_hook;
    std::unique_ptr<libhook::SyscallHook> chroot_hook;
    // Link operations hooks
    std::unique_ptr<libhook::SyscallHook> link_file_hook;
    std::unique_ptr<libhook::SyscallHook> unlink_file_hook;
    std::unique_ptr<libhook::SyscallHook> symbolic_link_file_hook;
    std::unique_ptr<libhook::SyscallHook> read_link_hook;

    /* Return hooks */
    std::map<std::pair<uint64_t, addr_t>, std::unique_ptr<libhook::ReturnHook>> ret_hooks;

    /* Callbacks */
    // Unified syscall callback (modern kernels)
    event_response_t syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t compat_syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    // What both do with a file syscall: `nr` an x86-64 number, `args` in its order
    void trace_syscall(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t nr, const char* syscall_name, const uint64_t args[6], addr_t pt_regs_addr);
    // Prints its record. False when a name it was given could not be read
    // `names` gets those it was given, or, for its second record, has what became of them
    enum class at
    {
        entry,
        copies,         // of its names, which the kernel is about to use
        returned,
    };
    bool handle_syscall(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t nr, const char* syscall_name, const uint64_t args[6], call_names& names, at when);

    // A call that has a second record when its names turn out to be others. The
    // kernel's copies of them are seen on the way (kernel_names_cb); without
    // those, a name that was not in memory at the entry is there at the return.
    struct pending_call
    {
        uint64_t nr;
        const char* syscall_name;
        std::array<uint64_t, 6> args;
        addr_t result_va;           // 0: in rax
        // Of the entry, for the record
        const char* method;
        uint64_t event_uid;
        gint64 timestamp;
        call_names names;

        size_t heap_bytes() const
        {
            return names.heap_bytes();
        }
    };
    // By a breakpoint shared with sysret, so none without it (--disable-sysret)
    std::unique_ptr<return_tracker<pending_call>> returns;
    void syscall_returned(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_call& call);
    void print_again(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_call& call, at when);

    // The kernel's copies of the names, by the functions of kernel_name_functions
    std::vector<std::unique_ptr<libhook::SyscallHook>> kernel_name_hooks;
    addr_t filename_name = 0, filename_uptr = 0;        // struct filename
    void hook_kernel_names();
    event_response_t kernel_names_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    void print_lost(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t nr, const char* syscall_name);
    void print_failure(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const char* syscall_name, const char* message);

    // A call that a tracer made another one of before the kernel makes it
    std::unique_ptr<linux_tracer_stops> tracer_stops;
    std::unique_ptr<libhook::SyscallHook> tracer_stop_hook;
    event_response_t tracer_stop_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    void call_replaced(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const linux_tracer_stops::call& before);

    // Legacy file operations callbacks
    event_response_t open_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t read_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t write_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t close_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t llseek_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t memfd_create_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t mknod_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t rename_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t truncate_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t allocate_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    // File attributes change callbacks
    event_response_t chmod_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t chown_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t utimes_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t access_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    // Directory operations callbacks
    event_response_t mkdir_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t rmdir_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t chdir_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t chroot_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    // Link operations callbacks
    event_response_t link_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t unlink_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t symbolic_link_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t read_link_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    /* Return callbacks */
    event_response_t open_file_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t memfd_create_file_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    /* Helper functions */
    void print_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params);
    void print_syscall_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const char* syscall_name, linux_data* params);

    /* Syscall argument extraction (modern kernels) */
    bool get_pt_regs_and_nr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t* pt_regs_addr, uint64_t* nr);
    bool read_pt_regs_arg(drakvuf_t drakvuf, addr_t pt_regs_addr, int arg_index, uint64_t* value);
    std::string get_filename_from_fd(drakvuf_t drakvuf, drakvuf_trap_info_t* info, int fd);
    std::string get_cwd(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    char* read_user_string(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t user_addr);
    bool read_user_memory(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t user_addr, void* out, size_t size);

    /* File info parsing */
    bool get_file_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params, addr_t struct_addr);
    bool get_path_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params, addr_t struct_addr);
    bool get_dentry_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params, addr_t struct_addr);
    void get_inode_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params, addr_t dentry_addr);
    std::string get_filepath(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t dentry_addr);
    std::string get_filepath_locked(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, addr_t dentry_addr);
    char* read_filename(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t fileaddr);

    void hook_compat_syscalls();
    void hook_tracer_stops();

    linux_filetracer(drakvuf_t drakvuf, bool disable_sysret, output_format_t output);
    linux_filetracer(const linux_filetracer&) = delete;
    linux_filetracer& operator=(const linux_filetracer&) = delete;
};

#endif
