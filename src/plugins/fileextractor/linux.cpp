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

#include <fcntl.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <algorithm>
#include <array>
#include <climits>
#include <cstring>
#include <mutex>
#include <optional>
#include <fstream>
#include <sstream>

#include <libvmi/libvmi.h>
#include <libdrakvuf/libdrakvuf.h>

#include "linux.h"
#include "plugins/output_format.h"
#include "plugins/helpers/linux_compat_syscall.h"

/* x86_64 syscall numbers */
#define __NR_write      1
#define __NR_close      3
#define __NR_mmap       9
#define __NR_pwrite64   18
#define __NR_writev     20
#define __NR_sendfile   40
#define __NR_splice     275
#define __NR_pwritev    296
#define __NR_copy_file_range 326
#define __NR_pwritev2   328

/* Offset names for drakvuf_get_kernel_struct_members_array_rva */
static const char* linux_offset_names[][2] =
{
    {"task_struct", "files"},
    {"files_struct", "fdt"},
    {"fdtable", "fd"},
    {"fdtable", "max_fds"},
    {"file", "f_path"},
    {"path", "dentry"},
};

/* Required GPR offsets — must be resolvable from the kernel profile */
static const char* fe_pt_regs_names_required[][2] =
{
    {"pt_regs", "r15"},
    {"pt_regs", "r14"},
    {"pt_regs", "r13"},
    {"pt_regs", "r12"},
    {"pt_regs", "bp"},
    {"pt_regs", "bx"},
    {"pt_regs", "r11"},
    {"pt_regs", "r10"},
    {"pt_regs", "r9"},
    {"pt_regs", "r8"},
    {"pt_regs", "ax"},
    {"pt_regs", "cx"},
    {"pt_regs", "dx"},
    {"pt_regs", "si"},
    {"pt_regs", "di"},
    {"pt_regs", "orig_ax"},
    {"pt_regs", "ip"},
};

/* Optional offsets — cs/ss may be inside anonymous unions on kernel 6.x+ (FRED) */
static const char* fe_pt_regs_names_optional[][2] =
{
    {"pt_regs", "cs"},
    {"pt_regs", "flags"},
    {"pt_regs", "sp"},
    {"pt_regs", "ss"},
};

static inline bool is_handled_syscall(uint64_t nr)
{
    switch (nr)
    {
        case __NR_close:
        case __NR_write:
        case __NR_pwrite64:
        case __NR_writev:
        case __NR_pwritev:
        case __NR_pwritev2:
        case __NR_sendfile:
        case __NR_splice:
        case __NR_copy_file_range:
        case __NR_mmap:
            return true;
        default:
            return false;
    }
}

/* mmap's flags, the same on x86-64 and i386: MAP_SHARED and MAP_SHARED_VALIDATE
 * of the type, and MAP_ANONYMOUS */
static inline bool is_shared_file_mapping(uint64_t flags)
{
    return ((flags & 0xf) == 1 || (flags & 0xf) == 3) && !(flags & 0x20);
}

linux_fileextractor::linux_fileextractor(drakvuf_t drakvuf, const fileextractor_config* config, output_format_t output)
    : pluginex(drakvuf, output)
    , dump_folder(config->dump_folder)
    , extract_size(config->extract_size)
    , exclude{config->exclude_file, "[FILEEXTRACTOR]"}
{
    PRINT_DEBUG("[FILEEXTRACTOR-LINUX] Initializing Linux fileextractor\n");
    PRINT_DEBUG("[FILEEXTRACTOR-LINUX] Dump folder: %s\n", dump_folder ? dump_folder : "(null)");
    PRINT_DEBUG("[FILEEXTRACTOR-LINUX] Extract size limit: %" PRIu64 "\n", extract_size);

    if (!dump_folder)
    {
        PRINT_DEBUG("[FILEEXTRACTOR-LINUX] No dump folder specified, extraction disabled\n");
        throw -1;
    }

    /* Create dump folder if it doesn't exist */
    mkdir(dump_folder, 0755);

    /* Get required pt_regs offsets (GPRs used for syscall argument reading) */
    if (!drakvuf_get_kernel_struct_members_array_rva(drakvuf, fe_pt_regs_names_required,
            __FE_PT_REGS_REQUIRED, this->regs.data()))
    {
        fprintf(stderr, "[FILEEXTRACTOR-LINUX] Failed to get required pt_regs offsets, fileextractor disabled\n");
        throw -1;
    }

    /* Get optional pt_regs offsets (cs/ss may be in anonymous unions on kernel 6.x+) */
    if (!drakvuf_get_kernel_struct_members_array_rva(drakvuf, fe_pt_regs_names_optional,
            __FE_PT_REGS_MAX - __FE_PT_REGS_REQUIRED, this->regs.data() + __FE_PT_REGS_REQUIRED))
    {
        fprintf(stderr, "[FILEEXTRACTOR-LINUX] Warning: optional pt_regs offsets unavailable (cs/ss)\n");
    }

    /* Get Linux struct offsets for fd resolution */
    if (!drakvuf_get_kernel_struct_members_array_rva(drakvuf, linux_offset_names, this->offsets.size(), this->offsets.data()))
    {
        PRINT_DEBUG("[FILEEXTRACTOR-LINUX] Warning: Failed to get some Linux offsets, fd resolution may not work\n");
    }

    this->has_inode_mode =
        drakvuf_get_kernel_struct_member_rva(drakvuf, "file", "f_inode", &this->file_f_inode) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "inode", "i_mode", &this->inode_i_mode);
    if (!this->has_inode_mode)
        fprintf(stderr, "[FILEEXTRACTOR-LINUX] Warning: the kernel profile lacks file.f_inode or inode.i_mode: writes to sockets and pipes are not told from writes to files\n");
    this->has_inode_generation =
        drakvuf_get_kernel_struct_member_rva(drakvuf, "inode", "i_generation", &this->inode_i_generation);
    this->has_positions = this->has_inode_mode &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "file", "f_pos", &this->file_f_pos) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "file", "f_flags", &this->file_f_flags) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "inode", "i_size", &this->inode_i_size);
    if (!this->has_positions)
        fprintf(stderr, "[FILEEXTRACTOR-LINUX] Warning: the kernel profile lacks file.f_pos, file.f_flags or inode.i_size: what is written after a seek is put at the end of the copy\n");

    this->has_file_mode = drakvuf_get_kernel_struct_member_rva(drakvuf, "file", "f_mode", &this->file_f_mode);

    addr_t ioac = 0, wchar = 0;
    const bool has_written =
        drakvuf_get_kernel_struct_member_rva(drakvuf, "task_struct", "ioac", &ioac) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "task_io_accounting", "wchar", &wchar);
    this->task_written = ioac + wchar;
    if (!has_written)
        fprintf(stderr, "[FILEEXTRACTOR-LINUX] Warning: the kernel profile lacks task_struct.ioac.wchar: a write is taken to have been made whole\n");
    else if (!config->disable_sysret)
        this->returns = std::make_unique<return_tracker<write_return_t>>(*this, "fileextractor", return_tracker_mode::kernel, "write return",
                [this](drakvuf_t drakvuf_, drakvuf_trap_info_t* info, write_return_t&)
    {
        std::lock_guard<std::mutex> lock(this->write_mtx);
        end_write(drakvuf_, info, true);
    });

    /* Register syscall hook - try do_syscall_64 first (reliable on FRED kernels
     * where x64_sys_call may be called via static_call, bypassing INT3 at entry) */
    syscall_hook = createSyscallHook("do_syscall_64", &linux_fileextractor::syscall_cb, "do_syscall_64", UNLIMITED_TTL, true);
    if (syscall_hook)
    {
        PRINT_DEBUG("[FILEEXTRACTOR-LINUX] Hooked do_syscall_64\n");

        /* The call it was before has written nothing, by the kernel's count */
        this->tracer_stops = std::make_unique<linux_tracer_stops>(*this, "fileextractor",
                [this](drakvuf_t drakvuf_, drakvuf_trap_info_t* info, const linux_tracer_stops::call&)
        {
            syscall_cb(drakvuf_, info);
        });
        if (this->tracer_stops->available())
            this->tracer_stop_hook = createSyscallHook(linux_tracer_stops::function, &linux_fileextractor::tracer_stop_cb, linux_tracer_stops::function, UNLIMITED_TTL, true);
        if (!this->tracer_stop_hook)
            fprintf(stderr, "[FILEEXTRACTOR-LINUX] The stops of a traced thread cannot be followed: what a tracer has it write is not extracted\n");
    }
    else
    {
        fprintf(stderr, "[FILEEXTRACTOR-LINUX] do_syscall_64 hook failed, trying x64_sys_call\n");
        /* Fallback to x64_sys_call */
        syscall_hook = createSyscallHook("x64_sys_call", &linux_fileextractor::syscall_cb, "x64_sys_call", UNLIMITED_TTL, true);
        if (syscall_hook)
        {
            PRINT_DEBUG("[FILEEXTRACTOR-LINUX] Hooked x64_sys_call\n");
        }
        else
        {
            fprintf(stderr, "[FILEEXTRACTOR-LINUX] No syscall entry point found, fileextractor disabled\n");
            throw -1;
        }
    }

    /* The syscalls of 32-bit processes, through the dispatcher the syscalls
     * plugin hooks for them */
    for (const char* dispatcher : linux_compat::dispatchers)
    {
        compat_syscall_hook = createSyscallHook(dispatcher, &linux_fileextractor::compat_syscall_cb, dispatcher, UNLIMITED_TTL, true);
        if (compat_syscall_hook)
        {
            PRINT_DEBUG("[FILEEXTRACTOR-LINUX] Hooked %s\n", dispatcher);
            break;
        }
    }
    if (!compat_syscall_hook)
        fprintf(stderr, "[FILEEXTRACTOR-LINUX] No 32-bit syscall dispatcher found, the files 32-bit processes write are not extracted\n");

    exit_hook = createSyscallHook("acct_collect", &linux_fileextractor::acct_collect_cb, "acct_collect", UNLIMITED_TTL, true);
}

bool linux_fileextractor::stop_impl()
{
    PRINT_DEBUG("[FILEEXTRACTOR-LINUX] Stopping, extracted %d files\n", sequence_number);

    /* A thread can be held in a write that was made, stopped before it returns.
     * There is nothing left to ask, so what was read at the call is taken. */
    std::lock_guard<std::mutex> lock(this->write_mtx);
    this->stopped = this->ending = true;
    for (auto& [thread, write] : this->in_flight)
    {
        drakvuf_trap_t trap{};
        trap.name = write.method;
        x86_registers_t none{};
        drakvuf_trap_info_t info{};
        info.trap = &trap;
        info.regs = &none;
        info.timestamp = g_get_real_time();
        info.event_uid = write.event_uid;
        info.proc_data = write.process;
        info.proc_data.name = write.process_name.c_str();
        if (write.way)
        {
            say_way(this->drakvuf, &info, write);
            continue;
        }
        store_write(this->drakvuf, &info, write, std::min<uint64_t>(write.count, write.data.size()));
        if (!(write.file->said & SAID_NOT_RETURNED))
            print_extraction_failure(this->drakvuf, &info, write.file->filename,
                "The trace ended before a write returned: the copy is of what it was to write");
        write.file->said |= SAID_NOT_RETURNED;
    }
    this->in_flight.clear();
    this->in_flight_files = {};
    this->in_flight_bytes = 0;
    this->ending = false;
    return true;
}

bool linux_fileextractor::get_pt_regs_and_nr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t* pt_regs_addr, uint64_t* nr)
{
    /*
     * For x64_sys_call: long x64_sys_call(struct pt_regs *regs, unsigned int nr)
     *   - rdi = pt_regs* (kernel address, bit 47 set)
     *   - esi = syscall number (32-bit)
     */
    if (VMI_GET_BIT(info->regs->rdi, 47))
    {
        *pt_regs_addr = info->regs->rdi;
        uint32_t nr_32 = (uint32_t)(info->regs->rsi & 0xFFFFFFFF);
        if (nr_32 < 0x1000)
        {
            *nr = nr_32;
            return true;
        }

        /* Fallback: read orig_rax from pt_regs */
        vmi_reader_guard vmi(drakvuf);
        return VMI_SUCCESS == vmi_read_addr_va(vmi, *pt_regs_addr + this->regs[FE_PT_REGS_ORIG_RAX], 0, nr);
    }

    /* Alternate style: do_syscall_64(unsigned long nr, struct pt_regs *regs) */
    *nr = info->regs->rdi;
    *pt_regs_addr = info->regs->rsi;
    return true;
}

bool linux_fileextractor::read_pt_regs_arg(drakvuf_t drakvuf, addr_t pt_regs_addr, int arg_index, uint64_t* value)
{
    /* x64 syscall args in pt_regs: rdi, rsi, rdx, r10, r8, r9 */
    static const int arg_offsets[] =
    {
        FE_PT_REGS_RDI, FE_PT_REGS_RSI, FE_PT_REGS_RDX,
        FE_PT_REGS_R10, FE_PT_REGS_R8, FE_PT_REGS_R9
    };

    if (arg_index < 0 || arg_index >= 6)
        return false;

    vmi_reader_guard vmi(drakvuf);
    return VMI_SUCCESS == vmi_read_addr_va(vmi, pt_regs_addr + this->regs[arg_offsets[arg_index]], 0, value);
}

/* The struct file behind a descriptor of the calling task, 0 when there is none */
addr_t linux_fileextractor::get_file_from_fd(drakvuf_t drakvuf, drakvuf_trap_info_t* info, int fd)
{
    if (fd < 0)
        return 0;

    vmi_reader_guard vmi(drakvuf);

    /* Get current task_struct */
    addr_t task = drakvuf_get_current_process(drakvuf, info);
    if (!task)
        return 0;

    /* task->files */
    addr_t files_struct;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, task + this->offsets[FE_LINUX_TASK_STRUCT_FILES], 0, &files_struct) || !files_struct)
        return 0;

    /* files->fdt */
    addr_t fdtable;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, files_struct + this->offsets[FE_LINUX_FILES_STRUCT_FDT], 0, &fdtable) || !fdtable)
        return 0;

    /* fdt->max_fds, then the index against it (2026-11-03, review M-4). The
     * fd is the sample's number: past the table it indexes whatever follows
     * the array in kernel memory, and the pointer found there is handed to
     * the dentry walk as a struct file. */
    uint32_t max_fds = 0;
    if (VMI_FAILURE == vmi_read_32_va(vmi, fdtable + this->offsets[FE_LINUX_FDTABLE_MAX_FDS], 0, &max_fds))
        return 0;
    if (static_cast<uint64_t>(fd) >= max_fds)
        return 0;

    /* fdt->fd (array of struct file*) */
    addr_t fd_array;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, fdtable + this->offsets[FE_LINUX_FDTABLE_FD], 0, &fd_array) || !fd_array)
        return 0;

    /* fd_array[fd] -> struct file* */
    addr_t file_struct;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, fd_array + fd * sizeof(addr_t), 0, &file_struct) || !file_struct)
        return 0;

    return file_struct;
}

linux_fileextractor::open_file_t linux_fileextractor::get_open_file(drakvuf_t drakvuf, drakvuf_trap_info_t* info, int fd)
{
    open_file_t opened;
    opened.file = get_file_from_fd(drakvuf, info, fd);
    if (!opened.file || !this->has_inode_mode)
        return opened;

    vmi_reader_guard vmi(drakvuf);
    if (VMI_SUCCESS == vmi_read_addr_va(vmi, opened.file + this->file_f_inode, 0, &opened.inode) &&
        opened.inode && this->has_inode_generation)
        vmi_read_32_va(vmi, opened.inode + this->inode_i_generation, 0, &opened.generation);
    return opened;
}

/* The file's path as the kernel resolves it, across mounts (file->f_path).
 * "" for what is in no tree: a socket, a pipe, a memfd. */
std::string linux_fileextractor::get_filename(drakvuf_t drakvuf, addr_t file_struct)
{
    if (!file_struct)
        return "";

    char* path = drakvuf_get_filepath_from_path(drakvuf, file_struct + this->offsets[FE_LINUX_FILE_F_PATH]);
    if (!path)
        return "";

    std::string result(path);
    g_free(path);
    return result;
}

/* file->f_inode->i_mode: the file's type and permissions. False when it
 * cannot be read. */
bool linux_fileextractor::get_file_mode(drakvuf_t drakvuf, addr_t file_struct, uint16_t* mode)
{
    if (!file_struct || !this->has_inode_mode)
        return false;

    vmi_reader_guard vmi(drakvuf);
    addr_t inode = 0;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, file_struct + this->file_f_inode, 0, &inode) || !inode)
        return false;
    return VMI_SUCCESS == vmi_read_16_va(vmi, inode + this->inode_i_mode, 0, mode);
}

/* Where the descriptor's file is written next, its O_* flags and its size.
 * False when the profile or the memory does not say, or when the struct file
 * is not that file any more: another thread can close it during a write. */
bool linux_fileextractor::read_position(drakvuf_t drakvuf, const open_file_t& opened, uint64_t* position, uint32_t* flags, uint64_t* size)
{
    if (!this->has_positions || !opened.inode)
        return false;

    vmi_reader_guard vmi(drakvuf);
    addr_t inode = 0;
    return VMI_SUCCESS == vmi_read_64_va(vmi, opened.file + this->file_f_pos, 0, position) &&
        VMI_SUCCESS == vmi_read_32_va(vmi, opened.file + this->file_f_flags, 0, flags) &&
        VMI_SUCCESS == vmi_read_64_va(vmi, opened.inode + this->inode_i_size, 0, size) &&
        VMI_SUCCESS == vmi_read_addr_va(vmi, opened.file + this->file_f_inode, 0, &inode) &&
        inode == opened.inode;
}

/* The kernel's count of what the calling thread has written. The result of a
 * call would not do: a signal's handler entered from it has it replaced by 0,
 * and a tracer writes what it likes there. */
bool linux_fileextractor::read_written(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t* written)
{
    const addr_t task = drakvuf_get_current_process(drakvuf, info);
    if (!task)
        return false;

    vmi_reader_guard vmi(drakvuf);
    return VMI_SUCCESS == vmi_read_64_va(vmi, task + this->task_written, 0, written);
}

/* How much could be read: up to the first page that is not in memory */
size_t linux_fileextractor::read_user_buffer(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t user_addr, size_t size, uint8_t* buffer)
{
    if (this->ending)
        return 0;

    vmi_reader_guard vmi(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = user_addr
    );

    size_t bytes_read = 0;
    vmi_read(vmi, &ctx, size, buffer, &bytes_read);
    return bytes_read;
}

std::string linux_fileextractor::sanitize_filename(const std::string& filename)
{
    std::string result;
    result.reserve(filename.size());

    for (char c : filename)
    {
        if (c == '/' || c == '\\')
            result += '_';
        else if (c >= 32 && c < 127)
            result += c;
        else
            result += '_';
    }

    /* Limit length */
    if (result.size() > 200)
        result = result.substr(result.size() - 200);

    return result;
}

std::string linux_fileextractor::make_dump_filename(const std::string& original_name, int seq_num)
{
    char buf[512];
    std::string sanitized = sanitize_filename(original_name);
    snprintf(buf, sizeof(buf), "%s/%08d_%s", dump_folder, seq_num, sanitized.c_str());
    return std::string(buf);
}

void linux_fileextractor::print_extraction_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    const std::string& filename, uint64_t size,
    const std::string& dump_path, const char* reason, uint64_t base, const changed_bytes_t* changed)
{
    /* Where in the file the copy begins, when that is not its beginning */
    std::optional<fmt::Nval<uint64_t>> offset;
    if (base)
        offset = fmt::Nval(base);
    /* No other record has these, not even empty */
    std::vector<std::pair<std::string, fmt::Aarg>> only_where_changed;
    if (changed)
    {
        const auto hex = [](const std::vector<uint8_t>& bytes)
        {
            std::ostringstream text;
            fmt::BinaryString(bytes.data(), bytes.size()).format(text);
            return fmt::Rstr(text.str());
        };
        only_where_changed.emplace_back(keyval("ChangedAt", fmt::Nval<unsigned long>(changed->at)));
        only_where_changed.emplace_back(keyval("BytesAtCall", hex(changed->read)));
        only_where_changed.emplace_back(keyval("BytesInFile", hex(changed->in_file)));
    }

    const char* process_name = !this->ending
        ? drakvuf_get_process_name(drakvuf, drakvuf_get_current_process(drakvuf, info), false)
        : g_strdup(info->proc_data.name);

    fmt::print(this->m_output_format, "fileextractor", drakvuf, info,
        keyval("Reason", fmt::Qstr(reason)),
        keyval("FileName", fmt::Estr(filename)),
        keyval("Size", fmt::Nval(size)),
        keyval("DumpFile", fmt::Estr(dump_path)),
        keyval("Offset", offset),
        keyval("ProcessName", fmt::Estr(process_name)),
        std::move(only_where_changed)
    );

    if (process_name)
        g_free(const_cast<char*>(process_name));
}

void linux_fileextractor::print_extraction_failure(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const std::string& filename, const char* message,
    const std::string& source)
{
    /* The file the kernel took the content from */
    std::optional<fmt::Estr<std::string>> from;
    if (!source.empty())
        from = fmt::Estr(source);

    fmt::print(this->m_output_format, "fileextractor_fail", drakvuf, info,
        keyval("FileName", fmt::Estr(filename)),
        keyval("Source", from),
        keyval("Message", fmt::Qstr(message))
    );
}

void linux_fileextractor::print_extraction_exclusion(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const std::string& filename)
{
    fmt::print(this->m_output_format, "fileextractor_skip", drakvuf, info,
        keyval("FileName", fmt::Estr(filename)),
        keyval("Message", fmt::Qstr("Excluded by filter"))
    );
}

/* Runs on several vCPU threads at once: every other syscall returns without a
 * lock, writes and closes take write_mtx */
event_response_t linux_fileextractor::syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    addr_t pt_regs_addr = 0;
    uint64_t nr = 0;

    if (!get_pt_regs_and_nr(drakvuf, info, &pt_regs_addr, &nr))
        return VMI_EVENT_RESPONSE_NONE;

    /* Every other syscall returns here, without a read or a lock */
    bool x32 = false;
    nr = linux_compat::x64_number(nr, &x32);
    if (!is_handled_syscall(nr))
        return VMI_EVENT_RESPONSE_NONE;

    uint64_t args[6] = {};
    /* Every allocation of a process is an mmap: the flags tell those apart */
    if (nr == __NR_mmap && (!read_pt_regs_arg(drakvuf, pt_regs_addr, 3, &args[3]) || !is_shared_file_mapping(args[3])))
        return VMI_EVENT_RESPONSE_NONE;
    if (!read_pt_regs_arg(drakvuf, pt_regs_addr, 0, &args[0]))
        return VMI_EVENT_RESPONSE_NONE;
    const int nargs = nr == __NR_close ? 1 : nr == __NR_write || nr == __NR_writev ? 3 : nr == __NR_pwrite64 ? 4 : 6;
    for (int i = 1; i < nargs; i++)
        read_pt_regs_arg(drakvuf, pt_regs_addr, i, &args[i]);
    /* The x32 pwritev2 has its flags where the x86-64 one has a half of the offset */
    if (x32 && nr == __NR_pwritev2)
        args[5] = args[4];

    handle_syscall(drakvuf, info, nr, args, pt_regs_addr, x32);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_fileextractor::tracer_stop_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    this->tracer_stops->stopped(drakvuf, info);
    return VMI_EVENT_RESPONSE_NONE;
}

/* A 32-bit process's close or write, handled as the x86-64 one.
 * Runs on several vCPU threads at once, as syscall_cb. */
event_response_t linux_fileextractor::compat_syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    addr_t pt_regs_addr = 0;
    uint64_t nr = 0;

    if (!linux_compat::get_pt_regs_and_nr(drakvuf, info, this->regs[FE_PT_REGS_ORIG_RAX], &pt_regs_addr, &nr))
        return VMI_EVENT_RESPONSE_NONE;

    const auto* translation = linux_compat::find(nr);
    const uint64_t x64_nr = nr == linux_compat::NR_OLD_MMAP ? __NR_mmap : translation ? translation->x64 : UINT64_MAX;
    if (!is_handled_syscall(x64_nr))
        return VMI_EVENT_RESPONSE_NONE;

    const size_t arg_regs[6] =
    {
        this->regs[FE_PT_REGS_RBX], this->regs[FE_PT_REGS_RCX], this->regs[FE_PT_REGS_RDX],
        this->regs[FE_PT_REGS_RSI], this->regs[FE_PT_REGS_RDI], this->regs[FE_PT_REGS_RBP]
    };
    uint64_t args[6] = {};
    if (!linux_compat::read_args(drakvuf, pt_regs_addr, arg_regs, args))
        return VMI_EVENT_RESPONSE_NONE;
    if (nr == linux_compat::NR_OLD_MMAP && !linux_compat::read_old_mmap_args(drakvuf, info, args))
        return VMI_EVENT_RESPONSE_NONE;
    linux_compat::to_x64_args(nr, args);

    if (x64_nr != __NR_mmap || is_shared_file_mapping(args[3]))
        handle_syscall(drakvuf, info, x64_nr, args, pt_regs_addr, true);
    return VMI_EVENT_RESPONSE_NONE;
}

/* acct_collect(long exitcode, int group_dead): do_exit calls it for every thread, for the last one with
 * group_dead set. The kernel closes what an ended process had open without a close, and gives its
 * number to another process. A thread killed in a write ends here and not at the write's return, with
 * its memory still there. Runs on several vCPU threads at once, as syscall_cb. */
event_response_t linux_fileextractor::acct_collect_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    const bool group_dead = static_cast<uint32_t>(drakvuf_get_function_argument(drakvuf, info, 2));
    const uint64_t pid = info->proc_data.pid;
    {
        std::lock_guard<std::mutex> lock(this->write_mtx);
        end_write(drakvuf, info, false);
    }
    if (!group_dead)
        return VMI_EVENT_RESPONSE_NONE;
    if (this->returns)
        this->returns->forget_process(pid);

    std::lock_guard<std::mutex> lock(this->write_mtx);
    auto file = this->tracked_files.lower_bound({ pid, INT_MIN });
    while (file != this->tracked_files.end() && file->first.first == pid)
    {
        this->followed.remove(file->second->name_bytes());
        file = this->tracked_files.erase(file);
    }
    this->ignored_fds.erase(this->ignored_fds.lower_bound({ pid, INT_MIN }), this->ignored_fds.upper_bound({ pid, INT_MAX }));
    return VMI_EVENT_RESPONSE_NONE;
}

/* Bytes of a write that are read at its call. They are the same at the return
 * unless something changed them, and a program has nearly all its writes within
 * this. The rest, and what is not in memory yet, is read at the return, when the
 * kernel has read it. */
static constexpr uint64_t READ_AT_CALL_BYTES = 1ULL << 20;
/* The same of all writes that have not returned */
static constexpr uint64_t MAX_IN_FLIGHT_BYTES = 64ULL << 20;

/* The most a system call writes: MAX_RW_COUNT */
static constexpr uint64_t MAX_WRITE_BYTES = 0x7ffff000;
/* The most parts one can have: UIO_MAXIOV */
static constexpr uint64_t MAX_PARTS = 1024;

void linux_fileextractor::handle_syscall(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t nr, const uint64_t args[6],
    addr_t pt_regs_addr, bool is_32bit)
{
    /* A closed descriptor can be reused for another file, which must not be
     * appended to the dump of this one */
    if (nr == __NR_close)
    {
        auto key = std::make_pair(static_cast<uint64_t>(info->proc_data.pid), (int)args[0]);
        std::lock_guard<std::mutex> lock(this->write_mtx);
        if (auto file = this->tracked_files.find(key); file != this->tracked_files.end())
        {
            this->followed.remove(file->second->name_bytes());
            this->tracked_files.erase(file);
        }
        this->ignored_fds.erase(key);
        return;
    }

    pending_write_t write;
    int fd = (int)args[0];
    int source = -1;
    switch (nr)
    {
        case __NR_write:
        case __NR_pwrite64:
            write.parts = { { args[1], args[2] } };
            write.positioned = nr == __NR_pwrite64;
            break;
        case __NR_writev:
        case __NR_pwritev:
        case __NR_pwritev2:
            write.iovec = args[1];
            write.iovcnt = args[2];
            write.is_32bit = is_32bit;
            /* pwritev2 at -1 writes where the file's position is */
            write.positioned = nr == __NR_pwritev || (nr == __NR_pwritev2 && args[3] != UINT64_MAX);
            write.rwf = nr == __NR_pwritev2 ? args[5] : 0;
            break;
        /* The kernel copies these by itself, from a file, a pipe or the memory
         * of the mapping: the bytes are in no buffer of the call */
        case __NR_sendfile:
            write.way = WAY_SENDFILE;
            source = (int)args[1];
            break;
        case __NR_splice:
            write.way = WAY_SPLICE;
            fd = (int)args[2];
            source = (int)args[0];
            break;
        case __NR_copy_file_range:
            write.way = WAY_COPY_FILE_RANGE;
            fd = (int)args[2];
            source = (int)args[0];
            break;
        case __NR_mmap:
            write.way = WAY_MAPPING;
            fd = (int)args[4];
            break;
        default:
            return;
    }
    write.at = args[3];

    /* 0 to 2 are not left out by their number: a shell's `> file` is
     * descriptor 1. A terminal, a pipe or a socket is told by its inode. */
    if (fd < 0)
        return;

    if (write.iovec && (!write.iovcnt || write.iovcnt > MAX_PARTS))
        return;
    /* These store the result where the process gets it from, and return nothing */
    if (!strcmp(info->trap->name, "do_syscall_64") || !strcmp(info->trap->name, "do_int80_syscall_32"))
        write.result_va = pt_regs_addr + this->regs[FE_PT_REGS_RAX];

    {
        std::lock_guard<std::mutex> lock(this->write_mtx);

        /* Past the per-trace cap nothing more is extracted: not even tracked,
         * since a tracking entry costs a path walk per new descriptor. */
        if (this->total_capped)
            return;

        write.file = follow_descriptor(drakvuf, info, fd);
        if (!write.file)
            return;
        if (write.way)
        {
            if (write.file->said & write.way || (write.way == WAY_MAPPING && !can_write(drakvuf, write.file->opened, args[2])))
                return;
            if (source >= 0)
                write.source = get_filename(drakvuf, get_file_from_fd(drakvuf, info, source));
        }
        if (!begin_write(drakvuf, info, std::move(write)))
            return;
    }

    /* Without the lock, as adding a breakpoint takes others */
    const addr_t ret_addr = drakvuf_get_function_return_address(drakvuf, info);
    if (ret_addr && return_track_result::tracked == this->returns->track(drakvuf, info, ret_addr, {}))
        return;

    PRINT_DEBUG("[FILEEXTRACTOR-LINUX] The return of a write cannot be followed\n");
    std::lock_guard<std::mutex> lock(this->write_mtx);
    if (auto call = this->in_flight.find({ info->proc_data.pid, info->proc_data.tid }); call != this->in_flight.end())
    {
        call->second.way ? say_way(drakvuf, info, call->second) : store_write(drakvuf, info, call->second, call->second.count);
        this->in_flight_files.remove(call->second.file->name_bytes());
        this->in_flight_bytes -= call->second.data.size();
        this->in_flight.erase(call);
    }
}

/* What the calling process's descriptor is open on, null when that is no file
 * that is extracted */
std::shared_ptr<linux_fileextractor::file_info_t> linux_fileextractor::follow_descriptor(drakvuf_t drakvuf, drakvuf_trap_info_t* info, int fd)
{
    /* Descriptors are per process. Not attached_proc_data, which only Windows
     * fills in: it is empty here, and every process would share one table */
    vmi_pid_t pid = info->proc_data.pid;
    auto file_key = std::make_pair(static_cast<uint64_t>(pid), fd);

    const open_file_t opened = get_open_file(drakvuf, info, fd);
    auto ignored = ignored_fds.find(file_key);
    if (ignored != ignored_fds.end())
    {
        if (ignored->second == opened)
            return nullptr;
        ignored_fds.erase(ignored);
    }
    /* Only spares looking at a descriptor again, for a while */
    if (ignored_fds.size() >= MAX_FOLLOWED_FILES)
        ignored_fds.clear();

    /* Get or create file tracking info */
    auto it = tracked_files.find(file_key);
    if (it != tracked_files.end() && !(it->second->opened == opened))
    {
        this->followed.remove(it->second->name_bytes());
        tracked_files.erase(it);
        it = tracked_files.end();
    }
    if (it != tracked_files.end())
        return it->second->excluded ? nullptr : it->second;

    /* New file - resolve filename and create tracking entry */
    const addr_t file_struct = opened.file;
    std::string filename = get_filename(drakvuf, file_struct);

    /* What is not a file is not extracted, by the inode's type and
     * whether or not it has a name: a socket, a pipe and an anon inode
     * (an eventfd; no type bits at all) are in no tree and have none,
     * so no name could have told them, and each request wget wrote to
     * its socket was "extracted" as unknown_fd_4. A character device is
     * a terminal or /dev/null. A regular file without a name is kept:
     * a memfd is one. Block devices are kept as they were. */
    uint16_t mode = 0;
    const bool has_mode = get_file_mode(drakvuf, file_struct, &mode);
    if (has_mode && (S_ISSOCK(mode) || S_ISFIFO(mode) || S_ISCHR(mode) || !(mode & S_IFMT)))
    {
        ignored_fds[file_key] = opened;
        return nullptr;
    }

    if (filename.empty())
        filename = "unknown_fd_" + std::to_string(fd);

    /* Skip certain paths that generate too much noise. Not /dev/, whose
     * devices the type has told: what is left there are the files of
     * /dev/shm, which were extracted when its paths lacked the mount. */
    if (filename.find("/proc/") == 0 ||
        filename.find("/sys/") == 0)
    {
        ignored_fds[file_key] = opened;
        return nullptr;
    }

    auto file_info = std::make_shared<file_info_t>();
    file_info->opened = opened;
    file_info->regular = has_mode && S_ISREG(mode);
    file_info->filename = filename;
    /* As on Windows: the whole name against each regexp, said once */
    file_info->excluded = exclude.match(filename);
    if (file_info->excluded)
        print_extraction_exclusion(drakvuf, info, filename);
    else
        begin_copy(*file_info);

    if (this->followed.full(file_info->name_bytes()))
    {
        print_extraction_info(drakvuf, info, filename, 0, file_info->dump_path,
            "Too many files are open for writing: what is written to those from now on goes into new copies");
        this->tracked_files.clear();
        this->followed = {};
    }
    this->followed.add(file_info->name_bytes());
    tracked_files.emplace(file_key, file_info);

    PRINT_DEBUG("[FILEEXTRACTOR-LINUX] New file: %s (seq=%d, pid=%d, fd=%d)\n",
        file_info->filename.c_str(), file_info->sequence_num, pid, fd);
    return file_info->excluded ? nullptr : file_info;
}

/* What is written to the file from now on goes into a copy of its own */
void linux_fileextractor::begin_copy(file_info_t& file)
{
    file.sequence_num = sequence_number++;
    file.dump_path = make_dump_filename(file.filename, file.sequence_num);
    file.base = file.size = 0;
    file.is_new = true;
    file.said = 0;
}

/* At the call. True when the write's return is to be followed; otherwise it
 * is dealt with. */
bool linux_fileextractor::begin_write(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t&& write)
{
    /* A thread makes one call at a time: one still here did not come back
     * where it was expected */
    end_write(drakvuf, info, false);

    file_info_t& file = *write.file;
    if (!write.way && !begin_bytes(drakvuf, info, write))
        return false;

    if (!this->returns || this->stopped || this->in_flight_files.full(file.name_bytes()) ||
        !read_written(drakvuf, info, &write.written_before))
    {
        write.way ? say_way(drakvuf, info, write) : store_write(drakvuf, info, write, write.count);
        return false;
    }

    write.method = info->trap->name;
    write.event_uid = info->event_uid;
    write.process = info->proc_data;
    write.process.name = nullptr;
    write.process_name = info->proc_data.name ?: "";
    this->in_flight_files.add(file.name_bytes());
    this->in_flight_bytes += write.data.size();
    this->in_flight.emplace(thread_t{ info->proc_data.pid, info->proc_data.tid }, std::move(write));
    return true;
}

/* What the write takes from the process's memory and where that goes, as far as
 * the call says. False when there is nothing to do. */
bool linux_fileextractor::begin_bytes(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t& write)
{
    file_info_t& file = *write.file;
    uint64_t position = 0;
    uint32_t flags = 0;
    if (read_position(drakvuf, file.opened, &position, &flags, &write.size_before))
    {
        write.appends = ((flags & O_APPEND) && !(write.rwf & RWF_NOAPPEND)) || (write.rwf & RWF_APPEND);
        if (write.appends)
            write.at = write.size_before;
        else if (!write.positioned)
            write.at = position;

        /* Cut meanwhile, by whoever and however: what follows is another
         * content, and what the copy has is no longer in the file */
        if (file.regular && !file.is_new && write.size_before < file.base + file.size)
            begin_copy(file);
    }
    else if (!write.positioned)
        write.at = write.size_before = file.base + file.size;

    /* What is not in memory yet, the list of the parts too, is looked at again
     * at the return */
    if (!write.parts.empty() || read_parts(drakvuf, info, write))
    {
        write.count = 0;
        for (const auto& [address, size] : write.parts)
            write.count = std::min(write.count + std::min(size, MAX_WRITE_BYTES), MAX_WRITE_BYTES);
    }
    else
        write.count = this->returns ? MAX_WRITE_BYTES : 0;
    if (!write.count)
    {
        if (write.parts.empty())
            say_missing(drakvuf, info, file);
        return false;
    }

    const uint64_t most = std::min({ write.count, READ_AT_CALL_BYTES, MAX_IN_FLIGHT_BYTES - this->in_flight_bytes });
    for (const auto& [address, size] : write.parts)
    {
        const size_t from = write.data.size(), n = std::min(size, most - from);
        write.data.resize(from + n);
        const size_t got = read_user_buffer(drakvuf, info, address, n, write.data.data() + from);
        write.data.resize(from + got);
        if (got < size)
            break;
    }
    return true;
}

/* The parts of a vectored write. False when their list is not in memory. */
bool linux_fileextractor::read_parts(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t& write)
{
    const size_t entry = write.is_32bit ? 8 : 16;
    std::vector<uint8_t> list(write.iovcnt * entry);
    if (read_user_buffer(drakvuf, info, write.iovec, list.size(), list.data()) < list.size())
        return false;

    for (size_t at = 0; at < list.size(); at += entry)
    {
        /* struct iovec { base, len } */
        uint64_t part[2] = {};
        for (int i = 0; i < 2; i++)
            memcpy(&part[i], &list[at + i * entry / 2], entry / 2);
        write.parts.emplace_back(part[0], part[1]);
    }
    return true;
}

/* Whether a mapping of the file can be written to: when the descriptor can, for
 * its protection may be changed later */
bool linux_fileextractor::can_write(drakvuf_t drakvuf, const open_file_t& opened, uint64_t prot)
{
    vmi_reader_guard vmi(drakvuf);
    uint32_t mode = 0;
    if (!this->has_file_mode || VMI_SUCCESS != vmi_read_32_va(vmi, opened.file + this->file_f_mode, 0, &mode))
        return prot & 0x2;      /* PROT_WRITE */
    return mode & 0x2;          /* FMODE_WRITE */
}

/* A file was written in a way that is not followed */
void linux_fileextractor::say_way(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t& write)
{
    if (write.file->said & write.way)
        return;
    write.file->said |= write.way;

    const char* message = write.way == WAY_SENDFILE ? "Written by sendfile, which is not followed: the copy is incomplete or missing"
        : write.way == WAY_SPLICE ? "Written by splice, which is not followed: the copy is incomplete or missing"
        : write.way == WAY_COPY_FILE_RANGE ? "Written by copy_file_range, which is not followed: the copy is incomplete or missing"
        : "Mapped shared and writable, which is not followed: the copy is incomplete or missing";
    print_extraction_failure(drakvuf, info, write.file->filename, message, write.source);
}

void linux_fileextractor::say_missing(drakvuf_t drakvuf, drakvuf_trap_info_t* info, file_info_t& file)
{
    if (file.said & SAID_MISSING)
        return;
    file.said |= SAID_MISSING;
    print_extraction_failure(drakvuf, info, file.filename,
        "Some of what was written could not be read from the memory of the process: the copy is incomplete");
}

/* At the return, or at the end of a thread that was killed in the call: what
 * the kernel wrote of it, and where. */
void linux_fileextractor::end_write(drakvuf_t drakvuf, drakvuf_trap_info_t* info, bool returned)
{
    auto call = this->in_flight.find({ info->proc_data.pid, info->proc_data.tid });
    if (call == this->in_flight.end())
        return;
    pending_write_t write = std::move(call->second);
    this->in_flight.erase(call);
    this->in_flight_files.remove(write.file->name_bytes());
    this->in_flight_bytes -= write.data.size();

    uint64_t written = 0;
    if (!read_written(drakvuf, info, &written))
        written = write.written_before + write.count;
    uint64_t made = std::min(written - write.written_before, write.count);

    /* What splice and mmap do is in no count. An error is -1 to -4095. */
    if (returned && (write.way == WAY_SPLICE || write.way == WAY_MAPPING))
    {
        uint64_t result = info->regs->rax;
        vmi_reader_guard vmi(drakvuf);
        if (write.result_va)
            vmi_read_64_va(vmi, write.result_va, 0, &result);
        made = (write.is_32bit ? static_cast<uint32_t>(result) < -4095u : result < -4095ul);
    }
    else if (write.way)
        made = !returned || written != write.written_before;
    if (!made)
        return;

    /* The records are of the call, as everything else said of it */
    drakvuf_trap_t trap = *info->trap;
    trap.name = write.method;
    drakvuf_trap_info_t call_info = *info;
    call_info.trap = &trap;
    call_info.event_uid = write.event_uid;

    if (write.way)
    {
        say_way(drakvuf, &call_info, write);
        return;
    }
    if (write.parts.empty() && !read_parts(drakvuf, &call_info, write))
        write.parts = { { 0, made } };      /* nowhere, so it is said to be missing */

    /* Between the call and the kernel's own look at it another thread, or
     * another process with the same open file, can have moved the position.
     * What the write left there says where it was, unless it was moved since. */
    uint64_t position = 0, size = 0;
    uint32_t flags = 0;
    if (read_position(drakvuf, write.file->opened, &position, &flags, &size))
    {
        const uint64_t end = write.appends && write.positioned ? size : position;
        write.placed = write.positioned && !write.appends ? true : end >= made && end - made == write.at;
        if ((write.appends || !write.positioned) && end >= made && end - made != write.at)
        {
            if (!write.appends && !(write.file->said & SAID_MOVED))
            {
                write.file->said |= SAID_MOVED;
                print_extraction_failure(drakvuf, &call_info, write.file->filename,
                    "The file's position was moved during a write: the copy is unsure of where that was");
            }
            if (end - made > write.at || write.appends)
                write.at = end - made;
        }
    }
    store_write(drakvuf, &call_info, write, made);
}

/* `made` bytes of the write into the copy of its file */
void linux_fileextractor::store_write(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t& write, uint64_t made)
{
    file_info_t& file = *write.file;
    if (this->total_capped || !made)
        return;

    /* Apply extract_size limit if set */
    if (extract_size > 0)
        made = std::min(made, extract_size);

    /* The copy has the layout of the file. Only what a program adds to the end
     * of one that was there before is without what it was added to, unless it
     * then goes back before that. */
    if (write.at < file.base)
        begin_copy(file);
    else if (file.is_new)
        file.base = !write.positioned && (write.appends || !file.regular || write.at <= write.size_before) ? write.at : 0;

    /* Whether there is room for it. Only this write is refused: the next one
     * can lie where the limits allow it. */
    const uint64_t size_before = file.size;
    uint64_t at = write.at - file.base, count = made;
    auto room = this->budget.add(file.size, at, count);
    if (room == copy_budget::room::past_holes && file.is_new)
    {
        file.base = write.at;
        at = 0;
        room = this->budget.add(file.size, at, count);
    }
    if (room == copy_budget::room::past_trace)
    {
        this->total_capped = true;
        print_extraction_info(drakvuf, info, file.filename, this->budget.extracted + count,
            file.dump_path, "per-trace extraction cap reached; nothing more is extracted");
        return;
    }
    if (room == copy_budget::room::past_holes)
    {
        if (!(file.said & SAID_HOLE))
            print_extraction_failure(drakvuf, info, file.filename,
                "A write is far past the end of the file, and the copies of the trace span too much without content: the copy is incomplete");
        file.said |= SAID_HOLE;
        return;
    }

    if (count)
    {
        unsigned found = 0;
        const bool was_new = file.is_new;
        changed_bytes_t changed;
        if (!store_bytes(drakvuf, info, write, at, count, size_before, &found, &changed))
            found |= SAID_NOT_STORED;
        else
        {
            file.is_new = false;
            if (was_new)
                print_extraction_info(drakvuf, info, file.filename, count, file.dump_path, "WriteFile", file.base);
        }

        if (found & SAID_MISSING)
            say_missing(drakvuf, info, file);
        found &= ~file.said;
        file.said |= found;
        if (found & SAID_REWRITTEN)
            print_extraction_info(drakvuf, info, file.filename, count, file.dump_path,
                "WriteFile over what was written before; the copy has the last content");
        if (found & SAID_CHANGED)
            print_extraction_info(drakvuf, info, file.filename, count, file.dump_path,
                "WriteFile of bytes that changed during the call; the copy has what the file got", 0, &changed);
        if (found & SAID_NOT_STORED)
            print_extraction_failure(drakvuf, info, file.filename, "A write could not be stored: the copy is incomplete");
    }

    if (room == copy_budget::room::past_file && !(file.said & SAID_FILE_LIMIT))
    {
        file.said |= SAID_FILE_LIMIT;
        print_extraction_info(drakvuf, info, file.filename, write.at,
            file.dump_path, "WriteFile past the per-file cap; what lies there is not extracted");
    }
}

/* What the file has where `n` bytes went, in place of what was read from the
 * process: another thread, or another process with the same memory, can have
 * changed that before the kernel took it, and put it back since. False when it
 * is the same, or when the file's page cache does not have it. */
bool linux_fileextractor::take_from_file(drakvuf_t drakvuf, const file_info_t& file, uint64_t at, const uint8_t* bytes, size_t n,
    std::vector<uint8_t>& in_file, changed_bytes_t* changed)
{
    static constexpr size_t SHOWN = 32;

    if (this->ending || !file.regular || !file.opened.inode)
        return false;
    {
        /* Closed meanwhile, and given to another file */
        addr_t inode = 0;
        vmi_reader_guard vmi(drakvuf);
        if (VMI_SUCCESS != vmi_read_addr_va(vmi, file.opened.file + this->file_f_inode, 0, &inode) || inode != file.opened.inode)
            return false;
    }

    std::array<uint8_t, VMI_PS_4KB> page;
    bool other = false;
    for (size_t done = 0, part = 0; done < n; done += part)
    {
        const uint64_t from = at + done;
        part = std::min<uint64_t>(n - done, VMI_PS_4KB - from % VMI_PS_4KB);

        addr_t frame = 0, again = 0;
        if (!drakvuf_linux_file_cache_frame(drakvuf, file.opened.file, from / VMI_PS_4KB, &frame))
        {
            /* Most likely none of them is there */
            if (!done)
                return false;
            continue;
        }
        size_t got = 0;
        {
            vmi_reader_guard vmi(drakvuf);
            vmi_read_pa(vmi, frame + from % VMI_PS_4KB, part, page.data(), &got);
        }
        if (got < part || !memcmp(page.data(), bytes + done, part) ||
            /* The kernel took the page for something else while it was read */
            !drakvuf_linux_file_cache_frame(drakvuf, file.opened.file, from / VMI_PS_4KB, &again) || again != frame)
            continue;

        if (!other)
        {
            other = true;
            in_file.assign(bytes, bytes + n);
            const size_t first = std::mismatch(page.data(), page.data() + part, bytes + done).first - page.data();
            const size_t shown = std::min(SHOWN, part - first);
            changed->at = from + first;
            changed->read.assign(bytes + done + first, bytes + done + first + shown);
            changed->in_file.assign(page.data() + first, page.data() + first + shown);
        }
        memcpy(in_file.data() + done, page.data(), part);
    }
    return other;
}

/* The bytes themselves, at `at` of the copy, which ended at `size_before`.
 * `found` is given what there is to say of them. */
bool linux_fileextractor::store_bytes(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const pending_write_t& write,
    uint64_t at, uint64_t count, uint64_t size_before, unsigned* found, changed_bytes_t* changed)
{
    static constexpr uint64_t CHUNK = 1ULL << 20;

    /* `in | out` on its own refuses to create */
    const file_info_t& file = *write.file;
    auto mode = std::ios::binary | std::ios::in | std::ios::out;
    std::fstream dump(file.dump_path, file.is_new ? mode | std::ios::trunc : mode);
    if (!dump.is_open())
        return false;

    std::vector<uint8_t> buffer, before, in_file;
    unsigned absent = 0;
    auto part = write.parts.begin();
    uint64_t in_part = 0;
    for (uint64_t done = 0; done < count;)
    {
        while (part != write.parts.end() && in_part == part->second)
        {
            ++part;
            in_part = 0;
        }
        if (part == write.parts.end())
        {
            *found |= SAID_MISSING;     /* the list was not the same any more */
            break;
        }

        size_t n = std::min({ count - done, CHUNK, part->second - in_part });
        const uint8_t* bytes = nullptr;
        if (done < write.data.size())
        {
            n = std::min(n, write.data.size() - done);
            bytes = write.data.data() + done;
        }
        else
        {
            buffer.resize(CHUNK);
            const addr_t from = part->first + in_part;
            const size_t got = read_user_buffer(drakvuf, info, from, n, buffer.data());
            if (!got)
            {
                /* The next page can be there. Not one of so many: the call
                 * can name any address when its return is not followed. */
                *found |= SAID_MISSING;
                if (++absent == 256)
                    break;
                n = std::min<uint64_t>(n, VMI_PS_4KB - (from & (VMI_PS_4KB - 1)));
                done += n;
                in_part += n;
                continue;
            }
            absent = 0;
            n = got;
            bytes = buffer.data();
        }

        changed_bytes_t here;
        if (write.placed && take_from_file(drakvuf, file, write.at + done, bytes, n, in_file, &here))
        {
            bytes = in_file.data();
            if (!(*found & SAID_CHANGED))
                *changed = here;
            *found |= SAID_CHANGED;
        }

        /* A header written again with its content is no news, a payload
         * written over is */
        if (at + done < size_before && !((file.said | *found) & SAID_REWRITTEN))
        {
            before.assign(std::min<uint64_t>(n, size_before - (at + done)), 0);
            dump.seekg(at + done);
            dump.read(reinterpret_cast<char*>(before.data()), before.size());
            dump.clear();
            for (size_t i = 0; i < before.size(); i++)
                if (before[i] && before[i] != bytes[i])
                {
                    *found |= SAID_REWRITTEN;
                    break;
                }
        }

        dump.seekp(at + done);
        dump.write(reinterpret_cast<const char*>(bytes), n);
        if (!dump.good())
            return false;
        done += n;
        in_part += n;
    }
    dump.close();
    return dump.good();
}
