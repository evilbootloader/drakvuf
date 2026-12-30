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

#include <libvmi/libvmi.h>
#include <fcntl.h>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <map>
#include <string>
#include <glib.h>

#include "private.h"
#include "linux.h"
#include "plugins/output_format.h"
#include "plugins/helpers/linux_compat_syscall.h"

using namespace filetracer_ns;

/* -------------------HELPER FUNCTIONS------------------ */

#define VERSION_GE(ver, x, y) \
    ((ver) && ((ver)->major > (x) || ((ver)->major == (x) && (ver)->minor >= (y))))

static std::string to_oct_str(uint64_t n)
{
    std::stringstream ss;
    ss << std::oct << n;
    return ss.str();
}

/* -----------------FILE INFO PARSING------------------ */

bool linux_filetracer::get_file_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params, addr_t file_addr)
{
    if (!file_addr)
        return false;

    return get_path_info(drakvuf, info, params, file_addr + this->offsets[_FILE_F_PATH]);
}

bool linux_filetracer::get_path_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params, addr_t path_addr)
{
    if (!path_addr)
        return false;

    addr_t dentry_addr = 0;
    {
        auto vmi = vmi_lock_guard(drakvuf);

        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = path_addr + this->offsets[_PATH_DENTRY]);

        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &dentry_addr) || !dentry_addr)
            return false;
    }

    // A path has its mount, so the name is the one the kernel resolves:
    // "/dev/null", where the dentry alone gives "/null"
    char* tmp = drakvuf_get_filepath_from_path(drakvuf, path_addr);
    params->filename = tmp ?: "";
    g_free(tmp);

    if (params->filename.empty())
        return false;

    get_inode_info(drakvuf, info, params, dentry_addr);
    return true;
}

bool linux_filetracer::get_dentry_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params, addr_t dentry_addr)
{
    if (!dentry_addr)
        return false;

    char* tmp = drakvuf_get_filepath_from_dentry(drakvuf, dentry_addr);
    params->filename = tmp ?: "";
    g_free(tmp);

    if (params->filename.empty())
        return false;

    get_inode_info(drakvuf, info, params, dentry_addr);
    return true;
}

void linux_filetracer::get_inode_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params, addr_t dentry_addr)
{
    auto vmi = vmi_lock_guard(drakvuf);

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3);

    addr_t inode;
    ctx.addr = dentry_addr + this->offsets[_DENTRY_D_INODE];
    if (VMI_SUCCESS == vmi_read_addr(vmi, &ctx, &inode) && inode)
    {
        uint16_t mode;
        ctx.addr = inode + this->offsets[_INODE_I_MODE];
        if (VMI_SUCCESS == vmi_read_16(vmi, &ctx, &mode) && mode)
        {
            params->permissions = mode & 0xfff;
            params->modes = parse_flags(mode, linux_file_modes, this->m_output_format);
        }

        uint32_t flags;
        ctx.addr = inode + this->offsets[_INODE_I_FLAGS];
        if (VMI_SUCCESS == vmi_read_32(vmi, &ctx, &flags) && flags)
            params->modes = parse_flags(flags, linux_inode_flags, this->m_output_format);

        uint32_t uid;
        ctx.addr = inode + this->offsets[_INODE_I_UID];
        if (VMI_SUCCESS == vmi_read_32(vmi, &ctx, &uid) && uid)
            params->uid = uid;

        uint32_t gid;
        ctx.addr = inode + this->offsets[_INODE_I_GID];
        if (VMI_SUCCESS == vmi_read_32(vmi, &ctx, &gid) && gid)
            params->gid = gid;
    }
}

void linux_filetracer::print_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, linux_data* params)
{
    std::vector<std::pair<std::string, fmt::Aarg>> extra_args;
    extra_args.emplace_back(keyval("FileName", fmt::Estr(params->filename)));
    if (!params->modes.empty())
        extra_args.emplace_back(keyval("Mode", fmt::Rstr(params->modes)));
    if (!params->flags.empty())
        extra_args.emplace_back(keyval("Flag", fmt::Rstr(params->flags)));
    if (params->uid)
        extra_args.emplace_back(keyval("UID", fmt::Rstr(std::to_string(*(params->uid)))));
    if (params->gid)
        extra_args.emplace_back(keyval("GID", fmt::Rstr(std::to_string(*(params->gid)))));
    if (params->file_handle)
        extra_args.emplace_back(keyval("FileHandle", fmt::Rstr(std::to_string(params->file_handle))));
    for (auto& arg : params->args)
        extra_args.emplace_back(std::make_pair(arg.first, fmt::Rstr(arg.second)));

    addr_t current_process = drakvuf_get_current_process(drakvuf, info);
    const char* thread_name = drakvuf_get_process_name(drakvuf, current_process, false);

    fmt::print(
        this->m_output_format,
        "filetracer",
        drakvuf,
        info,
        keyval("Permissions", fmt::Rstr(to_oct_str(params->permissions))),
        keyval("ThreadName", fmt::Estr(thread_name)),
        std::move(extra_args)
    );

    g_free(const_cast<char*>(thread_name));
}

char* linux_filetracer::read_filename(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t fileaddr)
{
    auto vmi = vmi_lock_guard(drakvuf);

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = fileaddr);

    return vmi_read_str(vmi, &ctx);
}

/* ---------------FILE OPERATIONS CALLBACK-------------- */

event_response_t linux_filetracer::open_file_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<linux_data>(info);

    addr_t file_struct = info->regs->rax;

    if (file_struct && file_struct != ~0ul && file_struct != ~1ul)
        if (get_file_info(drakvuf, info, params, file_struct))
            print_info(drakvuf, info, params);

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks.erase(hookID);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::open_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    struct file *do_filp_open(
        int dfd,
        struct filename *pathname,
        const struct open_flags *op
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s \n", info->trap->name);
    addr_t ret_addr = drakvuf_get_function_return_address(drakvuf, info);
    if (!ret_addr)
        return VMI_EVENT_RESPONSE_NONE;

    // Create new trap for return callback
    auto hook = this->createReturnHook<linux_data>(info, &linux_filetracer::open_file_ret_cb, info->trap->name);
    if (!hook)
        return VMI_EVENT_RESPONSE_NONE;
    auto params = libhook::GetTrapParams<linux_data>(hook->trap_);

    // Save data
    params->setResultCallParams(drakvuf, info);

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks[hookID] = std::move(hook);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::read_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    ssize_t vfs_read(
        struct file *file,
        char __user *buf,
        size_t count,
        loff_t *pos
    )
    // OR for ksys_read:
    // ssize_t ksys_read(unsigned int fd, char __user *buf, size_t count)
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t file_struct = drakvuf_get_function_argument(drakvuf, info, 1);
    uint64_t count = drakvuf_get_function_argument(drakvuf, info, 3);
    addr_t ppos = drakvuf_get_function_argument(drakvuf, info, 4);
    int64_t pos = 0;

    if (ppos)
    {
        auto vmi = vmi_lock_guard(drakvuf);

        ACCESS_CONTEXT(ctx, .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3, .addr = ppos);

        if (VMI_FAILURE == vmi_read_64(vmi, &ctx, (uint64_t*)&pos))
            pos = 0;
    }

    linux_data params;
    params.args["count"] = std::to_string(count);
    params.args["pos"] = std::to_string(pos);

    if (get_file_info(drakvuf, info, &params, file_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::write_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    ssize_t vfs_write(
        struct file *file,
        const char __user *buf,
        size_t count,
        loff_t *pos
    )
    // OR for ksys_write:
    // ssize_t ksys_write(unsigned int fd, const char __user *buf, size_t count)
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t file_struct = drakvuf_get_function_argument(drakvuf, info, 1);

    linux_data params;
    if (get_file_info(drakvuf, info, &params, file_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::close_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int filp_close(
        struct file *filp,
        fl_owner_t id
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t file_struct = drakvuf_get_function_argument(drakvuf, info, 1);

    linux_data params;
    if (get_file_info(drakvuf, info, &params, file_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::llseek_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    loff_t vfs_llseek(
        struct file *file,
        loff_t offset,
        int whence
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t file_struct = drakvuf_get_function_argument(drakvuf, info, 1);
    int64_t offset = drakvuf_get_function_argument(drakvuf, info, 2);
    int whence = drakvuf_get_function_argument(drakvuf, info, 3);

    linux_data params;
    params.args["offset"] = std::to_string(offset);
    params.args["whence"] = parse_flags(whence, linux_lseek_whence, this->m_output_format);
    if (get_file_info(drakvuf, info, &params, file_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::memfd_create_file_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<linux_data>(info);

    params->file_handle = info->regs->rax;

    if (params->file_handle > -1 && !params->filename.empty())
        print_info(drakvuf, info, params);

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks.erase(hookID);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::memfd_create_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // int __x64_sys_memfd_create (
    //     const char __user *uname,
    //     unsigned int flags
    // )
    //

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    auto vmi = vmi_lock_guard(drakvuf);
    addr_t pt_regs = drakvuf_get_function_argument(drakvuf, info, 1);

    addr_t file_name_addr;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, pt_regs + this->regs[PT_REGS_RDI], 0, &file_name_addr))
    {
        PRINT_DEBUG("[FILETRACER] Failed to read uname from memfd_create\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    uint32_t flags;
    if (VMI_FAILURE == vmi_read_32_va(vmi, pt_regs + this->regs[PT_REGS_RSI], 0, &flags))
    {
        PRINT_DEBUG("[FILETRACER] Failed to read uname from memfd_create\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    addr_t ret_addr = drakvuf_get_function_return_address(drakvuf, info);
    if (!ret_addr)
        return VMI_EVENT_RESPONSE_NONE;


    // Create new trap for return callback
    auto hook = this->createReturnHook<linux_data>(info, &linux_filetracer::memfd_create_file_ret_cb, info->trap->name);
    if (!hook)
        return VMI_EVENT_RESPONSE_NONE;
    auto params = libhook::GetTrapParams<linux_data>(hook->trap_);

    // Save data
    params->setResultCallParams(drakvuf, info);

    char* tmp = read_filename(drakvuf, info, file_name_addr);
    params->filename = tmp ?: "";
    g_free(tmp);

    params->flags = parse_flags(flags, linux_memfd_flags, this->m_output_format);

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks[hookID] = std::move(hook);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::mknod_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vfs_mknod(
        struct inode *dir,
        struct dentry *dentry,
        umode_t mode,
        dev_t dev
    )

    in 5.12+:
    int vfs_mknod(
        struct user_namespace *mnt_userns,
        struct inode *dir,
        struct dentry *dentry,
        umode_t mode,
        dev_t dev
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    auto ver = drakvuf_get_kernel_version(drakvuf, info);
    addr_t dentry_addr = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 3 : 2);

    linux_data params;
    if (get_dentry_info(drakvuf, info, &params, dentry_addr))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::rename_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vfs_rename(
        struct inode *old_dir,
        struct dentry *old_dentry,
        struct inode *new_dir,
        struct dentry *new_dentry,
        struct inode **delegated_inode,
        unsigned int flags
    )

    in 5.12:
    int vfs_rename(
        struct renamedata *rd
    )
    struct renamedata {
        struct user_namespace *old_mnt_userns;
        struct inode *old_dir;
        struct dentry *old_dentry;
        struct user_namespace *new_mnt_userns;
        struct inode *new_dir;
        struct dentry *new_dentry;
        struct inode **delegated_inode;
        unsigned int flags;
    } __randomize_layout;
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t old_dentry_addr;
    addr_t new_dentry_addr;

    auto ver = drakvuf_get_kernel_version(drakvuf, info);
    if (VERSION_GE(ver, 5, 12))
    {
        addr_t struct_addr = drakvuf_get_function_argument(drakvuf, info, 1);

        auto vmi = vmi_lock_guard(drakvuf);

        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3);

        ctx.addr = struct_addr + this->offsets[_RENAMEDATA_OLD_DENTRY];
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &old_dentry_addr))
            return VMI_EVENT_RESPONSE_NONE;

        ctx.addr = struct_addr + this->offsets[_RENAMEDATA_NEW_DENTRY];
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &new_dentry_addr))
            return VMI_EVENT_RESPONSE_NONE;
    }
    else
    {
        old_dentry_addr = drakvuf_get_function_argument(drakvuf, info, 2);
        new_dentry_addr = drakvuf_get_function_argument(drakvuf, info, 4);
    }

    char* tmp = drakvuf_get_filepath_from_dentry(drakvuf, old_dentry_addr);
    std::string old_name = tmp ?: "";
    g_free(tmp);

    if (old_name.empty())
        return VMI_EVENT_RESPONSE_NONE;

    linux_data params;
    params.args["old_name"] = old_name;
    if (get_dentry_info(drakvuf, info, &params, new_dentry_addr))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::truncate_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int do_truncate(
        struct dentry *dentry,
        loff_t length,
        unsigned int time_attrs,
        struct file *filp
    )

    in 5.12+:
    int do_truncate(
        struct user_namespace *mnt_userns,
        struct dentry *dentry,
        loff_t length,
        unsigned int time_attrs,
        struct file *filp
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    auto ver = drakvuf_get_kernel_version(drakvuf, info);
    addr_t dentry_addr = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 2 : 1);
    uint64_t length = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 3 : 2);

    linux_data params;
    params.args["length"] = std::to_string(length);

    if (get_dentry_info(drakvuf, info, &params, dentry_addr))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::allocate_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vfs_fallocate(
        struct file *file,
        int mode,
        loff_t offset,
        loff_t len
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t file_struct = drakvuf_get_function_argument(drakvuf, info, 1);
    int64_t offset = drakvuf_get_function_argument(drakvuf, info, 3);
    int64_t length = drakvuf_get_function_argument(drakvuf, info, 4);

    linux_data params;
    params.args["offset"] = std::to_string(offset);
    params.args["length"] = std::to_string(length);
    if (get_file_info(drakvuf, info, &params, file_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

/* ---------------FILE ATTRIBUTES CHANGE CALLBACK------- */

event_response_t linux_filetracer::chmod_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    static int chmod_common(
        const struct path *path,
        umode_t mode
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t path_struct = drakvuf_get_function_argument(drakvuf, info, 1);
    int64_t new_mode = drakvuf_get_function_argument(drakvuf, info, 2);

    linux_data params;
    params.args["new_permissions"] = to_oct_str(new_mode & 0xfff);
    params.args["new_mode"] = parse_flags(new_mode, linux_file_modes, this->m_output_format);
    if (get_path_info(drakvuf, info, &params, path_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::chown_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    static int chown_common(
        const struct path *path,
        uid_t user,
        gid_t group
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t path_struct = drakvuf_get_function_argument(drakvuf, info, 1);
    uint64_t new_uid = drakvuf_get_function_argument(drakvuf, info, 2);
    uint64_t new_gid = drakvuf_get_function_argument(drakvuf, info, 3);

    linux_data params;
    params.args["new_uid"] = std::to_string(new_uid);
    params.args["new_gid"] = std::to_string(new_gid);
    if (get_path_info(drakvuf, info, &params, path_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::utimes_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /* int vfs_utimes(
        const struct path *path,
        struct timespec64 *times
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t path_struct = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t struct_timespec64 = drakvuf_get_function_argument(drakvuf, info, 2);

    auto vmi = vmi_lock_guard(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = struct_timespec64 + this->offsets[_TIMESPEC64_TV_SEC]);

    uint64_t time_sec = 0;
    if (VMI_FAILURE == vmi_read_64(vmi, &ctx, &time_sec))
    {
        PRINT_DEBUG("[FILETRACER] Failed to read timespec64\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    linux_data params;
    if (time_sec)
        params.args["time_sec"] = std::to_string(time_sec);

    if (get_path_info(drakvuf, info, &params, path_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::access_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // static long do_faccessat(
    //     int dfd,
    //     const char __user *filename,
    //     int mode,
    //     int flags
    // )

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t file_name_addr = drakvuf_get_function_argument(drakvuf, info, 2);

    linux_data params;
    char* tmp = read_filename(drakvuf, info, file_name_addr);
    params.filename = tmp ?: "";
    g_free(tmp);

    if (!params.filename.empty())
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

/* ---------------DIRECTORY OPERATIONS CALLBACK--------- */

event_response_t linux_filetracer::mkdir_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vfs_mkdir(
        struct inode *dir,
        struct dentry *dentry,
        umode_t mode
    )

    in 5.12+:
    int vfs_mkdir(
        struct user_namespace *mnt_userns,
        struct inode *dir,
        struct dentry *dentry,
        umode_t mode
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    auto ver = drakvuf_get_kernel_version(drakvuf, info);
    addr_t dentry_addr = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 3 : 2);
    int64_t new_mode = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 4 : 3);

    linux_data params;
    params.args["new_permissions"] = to_oct_str(new_mode & 0xfff);
    params.args["new_mode"] = parse_flags(new_mode, linux_file_modes, this->m_output_format);

    if (get_dentry_info(drakvuf, info, &params, dentry_addr))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::rmdir_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vfs_rmdir(
        struct inode *dir,
        struct dentry *dentry
    )

    in 5.12+:
    int vfs_rmdir(
        struct user_namespace *mnt_userns,
        struct inode *dir,
        struct dentry *dentry
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    auto ver = drakvuf_get_kernel_version(drakvuf, info);
    addr_t dentry_addr = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 3 : 2);

    linux_data params;
    if (get_dentry_info(drakvuf, info, &params, dentry_addr))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::chdir_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    void set_fs_pwd(
        struct fs_struct *fs,
        const struct path *path
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t path_struct = drakvuf_get_function_argument(drakvuf, info, 2);

    linux_data params;
    if (get_path_info(drakvuf, info, &params, path_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::chroot_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    void set_fs_root(
        struct fs_struct *fs,
        const struct path *path
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t path_struct = drakvuf_get_function_argument(drakvuf, info, 2);

    linux_data params;
    if (get_path_info(drakvuf, info, &params, path_struct))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

/* ---------------LINK OPEARTIONS CALLBACK-------------- */

event_response_t linux_filetracer::link_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vfs_link(
        struct dentry *old_dentry,
        struct inode *dir,
        struct dentry *new_dentry,
        struct inode **delegated_inode
    )

    in 5.12+:
    int vfs_link(
        struct dentry *old_dentry,
        struct user_namespace *mnt_userns,
        struct inode *dir,
        struct dentry *new_dentry,
        struct inode **delegated_inode
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    auto ver = drakvuf_get_kernel_version(drakvuf, info);
    addr_t old_dentry_addr = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t new_dentry_addr = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 4 : 3);

    char* tmp = drakvuf_get_filepath_from_dentry(drakvuf, new_dentry_addr);
    std::string link_name = tmp ?: "";
    g_free(tmp);
    if (link_name.empty())
        return VMI_EVENT_RESPONSE_NONE;

    linux_data params;
    params.args["link_name"] = link_name;
    if (get_dentry_info(drakvuf, info, &params, old_dentry_addr))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::unlink_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vfs_unlink(
        struct inode *dir,
        struct dentry *dentry,
        struct inode **delegated_inode
    )

    in 5.12+:
    int vfs_unlink(
        struct user_namespace *mnt_userns,
        struct inode *dir,
        struct dentry *dentry,
        struct inode **delegated_inode
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    auto ver = drakvuf_get_kernel_version(drakvuf, info);
    addr_t dentry_addr = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 3 : 2);

    linux_data params;
    if (get_dentry_info(drakvuf, info, &params, dentry_addr))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::symbolic_link_file_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int vfs_symlink(
        struct inode *dir,
        struct dentry *dentry,
        const char *oldname
    )

    in 5.12+:
    int vfs_symlink(
        struct user_namespace *mnt_userns,
        struct inode *dir,
        struct dentry *dentry,
        const char *oldname
    )
    */

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    auto ver = drakvuf_get_kernel_version(drakvuf, info);
    addr_t dentry_addr = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 3 : 2);
    addr_t oldname_addr = drakvuf_get_function_argument(drakvuf, info, VERSION_GE(ver, 5, 12) ? 4 : 3);

    linux_data params;
    char* tmp = read_filename(drakvuf, info, oldname_addr);
    params.args["oldname"] = tmp ?: "";
    g_free(tmp);
    if (get_dentry_info(drakvuf, info, &params, dentry_addr))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t linux_filetracer::read_link_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // int vfs_readlink(
    //     struct dentry *dentry,
    //     char __user *buffer,
    //     int buflen
    // )

    PRINT_DEBUG("[FILETRACER] Callback : %s\n", info->trap->name);

    addr_t dentry_addr = drakvuf_get_function_argument(drakvuf, info, 1);
    uint64_t buflen = drakvuf_get_function_argument(drakvuf, info, 3);

    linux_data params;
    params.args["buflen"] = std::to_string(buflen);

    if (get_dentry_info(drakvuf, info, &params, dentry_addr))
        print_info(drakvuf, info, &params);

    return VMI_EVENT_RESPONSE_NONE;
}

/* ---------------SYSCALL-BASED FILE TRACING (Modern kernels 6.x+)-------------- */

// Linux x64 syscall numbers for file operations
enum linux_file_syscalls
{
    __NR_read = 0,
    __NR_write = 1,
    __NR_open = 2,
    __NR_close = 3,
    __NR_stat = 4,
    __NR_fstat = 5,
    __NR_lstat = 6,
    __NR_lseek = 8,
    __NR_mmap = 9,
    __NR_pread64 = 17,
    __NR_pwrite64 = 18,
    __NR_readv = 19,
    __NR_writev = 20,
    __NR_access = 21,
    __NR_dup = 32,
    __NR_dup2 = 33,
    __NR_sendfile = 40,
    __NR_fcntl = 72,
    __NR_flock = 73,
    __NR_fsync = 74,
    __NR_fdatasync = 75,
    __NR_truncate = 76,
    __NR_ftruncate = 77,
    __NR_getdents = 78,
    __NR_getcwd = 79,
    __NR_chdir = 80,
    __NR_fchdir = 81,
    __NR_rename = 82,
    __NR_mkdir = 83,
    __NR_rmdir = 84,
    __NR_creat = 85,
    __NR_link = 86,
    __NR_unlink = 87,
    __NR_symlink = 88,
    __NR_readlink = 89,
    __NR_chmod = 90,
    __NR_fchmod = 91,
    __NR_chown = 92,
    __NR_fchown = 93,
    __NR_lchown = 94,
    __NR_getdents64 = 217,
    __NR_openat = 257,
    __NR_mkdirat = 258,
    __NR_mknodat = 259,
    __NR_fchownat = 260,
    __NR_unlinkat = 263,
    __NR_renameat = 264,
    __NR_linkat = 265,
    __NR_symlinkat = 266,
    __NR_readlinkat = 267,
    __NR_fchmodat = 268,
    __NR_faccessat = 269,
    __NR_splice = 275,
    __NR_fallocate = 285,
    __NR_preadv = 295,
    __NR_pwritev = 296,
    __NR_renameat2 = 316,
    __NR_memfd_create = 319,
    __NR_copy_file_range = 326,
    __NR_preadv2 = 327,
    __NR_pwritev2 = 328,
    __NR_io_uring_setup = 425,
    __NR_openat2 = 437,
};

// mmap's PROT_EXEC and flags, the same on x86-64 and i386
static const uint64_t MMAP_PROT_EXEC = 0x4;
static const uint64_t MMAP_MAP_FIXED = 0x10;
static const uint64_t MMAP_MAP_ANONYMOUS = 0x20;
static const uint64_t MMAP_MAP_DENYWRITE = 0x800;

// Whether an mmap is one of a file to run code from: with PROT_EXEC, or the
// first glibc's loader makes of a library, which has MAP_DENYWRITE and, unlike
// those of the other segments, no address. A library need not have code in the
// file: its segments can be data, and what it runs is written into anonymous
// memory by its relocations.
static bool maps_code(uint64_t prot, uint64_t flags)
{
    return !(flags & MMAP_MAP_ANONYMOUS) &&
        ((prot & MMAP_PROT_EXEC) || (flags & (MMAP_MAP_DENYWRITE | MMAP_MAP_FIXED)) == MMAP_MAP_DENYWRITE);
}

static const char* get_syscall_name(uint64_t nr)
{
    switch (nr)
    {
        case __NR_read:
            return "read";
        case __NR_write:
            return "write";
        case __NR_open:
            return "open";
        case __NR_close:
            return "close";
        case __NR_stat:
            return "stat";
        case __NR_fstat:
            return "fstat";
        case __NR_lstat:
            return "lstat";
        case __NR_lseek:
            return "lseek";
        case __NR_pread64:
            return "pread64";
        case __NR_pwrite64:
            return "pwrite64";
        case __NR_readv:
            return "readv";
        case __NR_writev:
            return "writev";
        case __NR_access:
            return "access";
        case __NR_dup:
            return "dup";
        case __NR_dup2:
            return "dup2";
        case __NR_sendfile:
            return "sendfile";
        case __NR_truncate:
            return "truncate";
        case __NR_ftruncate:
            return "ftruncate";
        case __NR_getcwd:
            return "getcwd";
        case __NR_chdir:
            return "chdir";
        case __NR_fchdir:
            return "fchdir";
        case __NR_rename:
            return "rename";
        case __NR_mkdir:
            return "mkdir";
        case __NR_rmdir:
            return "rmdir";
        case __NR_creat:
            return "creat";
        case __NR_link:
            return "link";
        case __NR_unlink:
            return "unlink";
        case __NR_symlink:
            return "symlink";
        case __NR_readlink:
            return "readlink";
        case __NR_chmod:
            return "chmod";
        case __NR_fchmod:
            return "fchmod";
        case __NR_chown:
            return "chown";
        case __NR_fchown:
            return "fchown";
        case __NR_lchown:
            return "lchown";
        case __NR_getdents64:
            return "getdents64";
        case __NR_openat:
            return "openat";
        case __NR_mkdirat:
            return "mkdirat";
        case __NR_mknodat:
            return "mknodat";
        case __NR_fchownat:
            return "fchownat";
        case __NR_unlinkat:
            return "unlinkat";
        case __NR_renameat:
            return "renameat";
        case __NR_linkat:
            return "linkat";
        case __NR_symlinkat:
            return "symlinkat";
        case __NR_readlinkat:
            return "readlinkat";
        case __NR_fchmodat:
            return "fchmodat";
        case __NR_faccessat:
            return "faccessat";
        case __NR_splice:
            return "splice";
        case __NR_fallocate:
            return "fallocate";
        case __NR_preadv:
            return "preadv";
        case __NR_pwritev:
            return "pwritev";
        case __NR_renameat2:
            return "renameat2";
        case __NR_memfd_create:
            return "memfd_create";
        case __NR_copy_file_range:
            return "copy_file_range";
        case __NR_preadv2:
            return "preadv2";
        case __NR_pwritev2:
            return "pwritev2";
        case __NR_io_uring_setup:
            return "io_uring_setup";
        case __NR_openat2:
            return "openat2";
        case __NR_mmap:
            return "mmap";
        default:
            return nullptr;
    }
}

static bool is_file_syscall(uint64_t nr)
{
    return get_syscall_name(nr) != nullptr;
}

bool linux_filetracer::get_pt_regs_and_nr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t* pt_regs_addr, uint64_t* nr)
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

        // Fallback: read orig_rax from pt_regs
        vmi_reader_guard vmi(drakvuf);
        return VMI_SUCCESS == vmi_read_addr_va(vmi, *pt_regs_addr + this->regs[PT_REGS_ORIG_RAX], 0, nr);
    }

    // Newer kernel style: do_syscall_64(unsigned long nr, struct pt_regs *regs)
    *nr = info->regs->rdi;
    *pt_regs_addr = info->regs->rsi;
    return true;
}

bool linux_filetracer::read_pt_regs_arg(drakvuf_t drakvuf, addr_t pt_regs_addr, int arg_index, uint64_t* value)
{
    // x64 syscall args in pt_regs: rdi, rsi, rdx, r10, r8, r9
    static const int arg_offsets[] =
    {
        PT_REGS_RDI, PT_REGS_RSI, PT_REGS_RDX, PT_REGS_R10, PT_REGS_R8, PT_REGS_R9
    };

    if (arg_index < 0 || arg_index >= 6)
        return false;

    vmi_reader_guard vmi(drakvuf);
    return VMI_SUCCESS == vmi_read_addr_va(vmi, pt_regs_addr + this->regs[arg_offsets[arg_index]], 0, value);
}

// A name as the kernel copies one, up to PATH_MAX. Nothing when it could not be
// read to its end: what lies before a page that is not in memory is the name of
// another file.
char* linux_filetracer::read_user_string(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t user_addr)
{
    if (!user_addr)
        return nullptr;

    vmi_reader_guard vmi(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3);

    std::string name;
    char page[VMI_PS_4KB];
    while (name.size() < PATH_MAX)
    {
        ctx.addr = user_addr + name.size();
        const size_t size = std::min<size_t>(VMI_PS_4KB - (ctx.addr & (VMI_PS_4KB - 1)), PATH_MAX - name.size());
        size_t got = 0;
        vmi_read(vmi, &ctx, size, page, &got);
        if (const char* end = static_cast<const char*>(memchr(page, 0, got)))
        {
            name.append(page, end - page);
            break;
        }
        if (got < size)
            return nullptr;
        name.append(page, got);
    }
    return g_strdup(name.c_str());
}

bool linux_filetracer::read_user_memory(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t user_addr, void* out, size_t size)
{
    if (!user_addr)
        return false;

    vmi_reader_guard vmi(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = user_addr);

    return VMI_SUCCESS == vmi_read(vmi, &ctx, size, out, nullptr);
}

std::string linux_filetracer::get_filename_from_fd(drakvuf_t drakvuf, drakvuf_trap_info_t* info, int fd)
{
    if (fd < 0)
        return "";

    // Get current task's files_struct
    addr_t task = drakvuf_get_current_process(drakvuf, info);
    if (!task)
        return "";

    vmi_reader_guard vmi(drakvuf);

    // task_struct->files (struct files_struct *)
    addr_t files_struct;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, task + this->offsets[_TASK_STRUCT_FILES], 0, &files_struct) || !files_struct)
        return "";

    // files_struct->fdt (struct fdtable *)
    addr_t fdtable;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, files_struct + this->offsets[_FILES_STRUCT_FDT], 0, &fdtable) || !fdtable)
        return "";

    // fdtable->max_fds, then the index against it (2026-11-03, review M-4):
    // the fd is the sample's number, and past the table it indexes whatever
    // follows the array in kernel memory.
    uint32_t max_fds = 0;
    if (VMI_FAILURE == vmi_read_32_va(vmi, fdtable + this->offsets[_FDTABLE_MAX_FDS], 0, &max_fds))
        return "";
    if (static_cast<uint64_t>(fd) >= max_fds)
        return "";

    // fdtable->fd (struct file **fd)
    addr_t fd_array;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, fdtable + this->offsets[_FDTABLE_FD], 0, &fd_array) || !fd_array)
        return "";

    // fd_array[fd] -> struct file *
    addr_t file_struct;
    if (VMI_FAILURE == vmi_read_addr_va(vmi, fd_array + fd * sizeof(addr_t), 0, &file_struct) || !file_struct)
        return "";

    // file->f_path, dentry and mount: the path as the kernel resolves it,
    // "/proc/meminfo" and not the "/meminfo" it is within procfs
    char* path = drakvuf_get_filepath_from_path(drakvuf, file_struct + this->offsets[_FILE_F_PATH]);
    if (!path)
        return "";

    std::string result(path);
    g_free(path);
    return result;
}

// The working directory of the calling task, fs->pwd: what a relative path
// is resolved from. "" when it cannot be read.
std::string linux_filetracer::get_cwd(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // The offsets table does not say which members it found; neither is at 0
    if (!this->offsets[_TASK_STRUCT_FS] || !this->offsets[_FS_STRUCT_PWD])
        return "";

    addr_t task = drakvuf_get_current_process(drakvuf, info);
    if (!task)
        return "";

    addr_t fs = 0;
    {
        vmi_reader_guard vmi(drakvuf);
        if (VMI_FAILURE == vmi_read_addr_va(vmi, task + this->offsets[_TASK_STRUCT_FS], 0, &fs) || !fs)
            return "";
    }

    char* path = drakvuf_get_filepath_from_path(drakvuf, fs + this->offsets[_FS_STRUCT_PWD]);
    if (!path)
        return "";

    std::string result(path);
    g_free(path);
    return result;
}

void linux_filetracer::print_syscall_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const char* syscall_name, linux_data* params)
{
    std::vector<std::pair<std::string, fmt::Aarg>> extra_args;

    if (!params->filename.empty())
        extra_args.emplace_back(keyval("FileName", fmt::Estr(params->filename)));
    if (!params->cwd.empty())
        extra_args.emplace_back(keyval("Cwd", fmt::Estr(params->cwd)));
    if (params->file_handle)
        extra_args.emplace_back(keyval("FileHandle", fmt::Nval(static_cast<uint64_t>(params->file_handle))));
    for (auto& arg : params->args)
        extra_args.emplace_back(std::make_pair(arg.first, fmt::Rstr(arg.second)));

    addr_t current_process = drakvuf_get_current_process(drakvuf, info);
    const char* thread_name = drakvuf_get_process_name(drakvuf, current_process, false);

    fmt::print(
        this->m_output_format,
        "filetracer",
        drakvuf,
        info,
        keyval("Syscall", fmt::Qstr(syscall_name)),
        keyval("ThreadName", fmt::Rstr(thread_name)),
        std::move(extra_args)
    );

    g_free(const_cast<char*>(thread_name));
}

// Runs on several vCPU threads at once: it only reads guest memory and the offsets found at startup
event_response_t linux_filetracer::syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    addr_t pt_regs_addr = 0;
    uint64_t nr = 0;

    if (!get_pt_regs_and_nr(drakvuf, info, &pt_regs_addr, &nr))
    {
        PRINT_DEBUG("[FILETRACER] get_pt_regs_and_nr failed\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    // Filter for file-related syscalls only. One made by the x32 ABI is the
    // same call by another number.
    bool x32 = false;
    nr = linux_compat::x64_number(nr, &x32);
    if (!is_file_syscall(nr))
        return VMI_EVENT_RESPONSE_NONE;

    // Read syscall arguments from pt_regs
    uint64_t args[6] = {};
    if (nr == __NR_mmap)
    {
        // Every allocation of a process is an mmap. The one of interest maps a file to run
        // from, and these two say so before anything else is read.
        if (!read_pt_regs_arg(drakvuf, pt_regs_addr, 2, &args[2]) || !read_pt_regs_arg(drakvuf, pt_regs_addr, 3, &args[3]) ||
            !maps_code(args[2], args[3]))
            return VMI_EVENT_RESPONSE_NONE;
        read_pt_regs_arg(drakvuf, pt_regs_addr, 4, &args[4]);
    }
    else
    {
        const int nargs = nr == __NR_splice || nr == __NR_copy_file_range ? 5 : 4;
        for (int i = 0; i < nargs; i++)
            read_pt_regs_arg(drakvuf, pt_regs_addr, i, &args[i]);
    }

    trace_syscall(drakvuf, info, nr, get_syscall_name(nr), args, pt_regs_addr);
    return VMI_EVENT_RESPONSE_NONE;
}

/*
 * A 32-bit process's syscall, handled as the x86-64 syscall doing the same
 * and printed under its own name: an i386 `open` is an `open`, `stat64` is
 * handled as `stat` is. Runs on several vCPU threads at once, as syscall_cb.
 */
event_response_t linux_filetracer::compat_syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    addr_t pt_regs_addr = 0;
    uint64_t nr = 0;

    if (!linux_compat::get_pt_regs_and_nr(drakvuf, info, this->regs[PT_REGS_ORIG_RAX], &pt_regs_addr, &nr))
    {
        PRINT_DEBUG("[FILETRACER] linux_compat::get_pt_regs_and_nr failed\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    static const linux_compat::translation old_mmap{ linux_compat::NR_OLD_MMAP, __NR_mmap, "mmap" };
    const auto* translation = nr == linux_compat::NR_OLD_MMAP ? &old_mmap : linux_compat::find(nr);
    if (!translation || !is_file_syscall(translation->x64))
        return VMI_EVENT_RESPONSE_NONE;

    const size_t arg_regs[6] =
    {
        this->regs[PT_REGS_RBX], this->regs[PT_REGS_RCX], this->regs[PT_REGS_RDX],
        this->regs[PT_REGS_RSI], this->regs[PT_REGS_RDI], this->regs[PT_REGS_RBP]
    };
    uint64_t args[6] = {};
    if (!linux_compat::read_args(drakvuf, pt_regs_addr, arg_regs, args) ||
        (nr == linux_compat::NR_OLD_MMAP && !linux_compat::read_old_mmap_args(drakvuf, info, args)))
        return VMI_EVENT_RESPONSE_NONE;
    linux_compat::to_x64_args(nr, args);

    trace_syscall(drakvuf, info, translation->x64, translation->name, args, pt_regs_addr);
    return VMI_EVENT_RESPONSE_NONE;
}

void linux_filetracer::trace_syscall(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t nr, const char* syscall_name, const uint64_t args[6], addr_t pt_regs_addr)
{
    call_names names;
    const bool whole = handle_syscall(drakvuf, info, nr, syscall_name, args, names, at::entry) && nr != __NR_io_uring_setup;
    if (whole && (names.empty() || this->kernel_name_hooks.empty()))
        return;

    if (this->returns && !this->is_stopping())
    {
        pending_call call{ nr, syscall_name, {}, 0, info->trap->name, info->event_uid, info->timestamp, std::move(names) };
        std::copy(args, args + 6, call.args.begin());
        // These store the result where the process gets it from, and return nothing
        if (!strcmp(info->trap->name, "do_syscall_64") || !strcmp(info->trap->name, "do_int80_syscall_32"))
            call.result_va = pt_regs_addr + this->regs[PT_REGS_RAX];

        const addr_t ret_addr = drakvuf_get_function_return_address(drakvuf, info);
        if (ret_addr && return_track_result::tracked == this->returns->track(drakvuf, info, ret_addr, std::move(call)))
            return;
    }
    if (!whole)
        print_lost(drakvuf, info, nr, syscall_name);
}

// The second record of a call is one of the call too: it has the call's time and
// EventUID, by which a reader finds the call's other records and its result
void linux_filetracer::print_again(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_call& call, at when)
{
    drakvuf_trap_t trap = *info->trap;
    trap.name = call.method;
    drakvuf_trap_info_t call_info = *info;
    call_info.trap = &trap;
    call_info.event_uid = call.event_uid;
    call_info.timestamp = call.timestamp;
    if (call.nr == __NR_io_uring_setup || !handle_syscall(drakvuf, &call_info, call.nr, call.syscall_name, call.args.data(), call.names, when))
        print_lost(drakvuf, &call_info, call.nr, call.syscall_name);
}

void linux_filetracer::syscall_returned(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_call& call)
{
    // Nothing is left to say of nearly every one
    if (call.nr != __NR_io_uring_setup && !call.names.unread())
        return;

    uint64_t result = info->regs->rax;
    if (call.result_va)
    {
        vmi_reader_guard vmi(drakvuf);
        vmi_read_64_va(vmi, call.result_va, 0, &result);
    }
    // An i386 result is the low half of what is there
    const int error = result >= -4095ull || (result >> 32 == 0 && result >= 0xfffff001) ? static_cast<int>(result) : 0;

    // No ring was made, or the kernel could not read the name either, and did nothing
    if (call.nr == __NR_io_uring_setup ? error : error == -EFAULT)
        return;
    print_again(drakvuf, info, call, at::returned);
}

// At a function that is given the kernel's copies of a call's names, in the
// thread that makes the call. The kernel's own opens and those of an exec come
// here as well: they belong to no call that waits.
event_response_t linux_filetracer::kernel_names_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    const auto function = std::find_if(std::begin(kernel_name_functions), std::end(kernel_name_functions), [&](const auto& f)
    {
        return !strcmp(f.name, info->trap->name);
    });
    if (function == std::end(kernel_name_functions) || !this->returns)
        return VMI_EVENT_RESPONSE_NONE;

    // Whether the call this thread is in waits for the kernel's copy of the
    // name at an address, or of any
    const auto waits_for = [&](std::optional<addr_t> from)
    {
        bool yes = false;
        this->returns->update_current(info, [&](pending_call& pending)
        {
            yes = from ? pending.names.wants(*from) : pending.names.wants_any();
        });
        return yes;
    };

    std::optional<pending_call> call;
    for (int argument : function->arguments)
    {
        // Before anything is read: most of what comes here is of no call that waits
        if (!argument || !waits_for({}))
            break;

        const addr_t filename = drakvuf_get_function_argument(drakvuf, info, argument);
        addr_t text = 0, from = 0;
        {
            vmi_reader_guard vmi(drakvuf);
            // An error in place of one is no address
            if (VMI_SUCCESS != vmi_read_addr_va(vmi, filename + this->filename_uptr, 0, &from) ||
                VMI_SUCCESS != vmi_read_addr_va(vmi, filename + this->filename_name, 0, &text))
                continue;
        }
        if (!waits_for(from))
            continue;

        char* copy = read_user_string(drakvuf, info, text);
        if (!copy)
            continue;
        this->returns->update_current(info, [&](pending_call& pending)
        {
            pending.names.copied(from, copy);
            if (pending.names.to_correct())
                call = pending;
        });
        g_free(copy);
    }
    if (call)
        print_again(drakvuf, info, *call, at::copies);
    return VMI_EVENT_RESPONSE_NONE;
}

void linux_filetracer::print_lost(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t nr, const char* syscall_name)
{
    const char* message = nr == __NR_io_uring_setup
        ? "io_uring was set up: the file operations made through it are in no record, and what it writes is not copied"
        : "A file name given to a system call could not be read: the record of the call is without it";
    print_failure(drakvuf, info, syscall_name, message);
}

void linux_filetracer::print_failure(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const char* syscall_name, const char* message)
{
    fmt::print(this->m_output_format, "filetracer_fail", drakvuf, info,
        keyval("Syscall", fmt::Qstr(syscall_name)),
        keyval("Message", fmt::Qstr(message))
    );
}

event_response_t linux_filetracer::tracer_stop_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    this->tracer_stops->stopped(drakvuf, info);
    return VMI_EVENT_RESPONSE_NONE;
}

void linux_filetracer::call_replaced(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const linux_tracer_stops::call& before)
{
    bool x32 = false;
    const uint64_t nr = linux_compat::x64_number(before.nr, &x32);
    // It has a record, of what was not done
    if (is_file_syscall(nr) && (nr != __NR_mmap || maps_code(before.args[2], before.args[3])))
        print_failure(drakvuf, info, get_syscall_name(nr),
            "A tracer made another call of this one before the kernel made it: the record of it is of a call that was not made");
    syscall_cb(drakvuf, info);
}

bool linux_filetracer::handle_syscall(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t nr, const char* syscall_name, const uint64_t args[6], call_names& names, at when)
{
    linux_data params;
    bool unread = false;
    size_t name_number = 0;
    auto read_name = [&](uint64_t address)
    {
        char* name = nullptr;
        if (const auto known = names.text(name_number))
            name = g_strdup(known->c_str());
        else
            name = read_user_string(drakvuf, info, address);
        if (when == at::entry)
            names.add(address, name ? std::make_optional<std::string>(name) : std::nullopt);
        name_number++;
        unread = unread || (address && !name);
        return name;
    };
    const uint64_t arg0 = args[0], arg1 = args[1], arg2 = args[2], arg3 = args[3];

    // A relative path is resolved from the working directory, unless a
    // dirfd says from where: FileName stays as the process passed it, and
    // Cwd, or the dirfd's own path (`dirfd_path`, `olddirfd_path`,
    // `newdirfd_path`), says what it is relative to. An empty path can be the
    // descriptor's file itself (AT_EMPTY_PATH).
    bool relative = false;
    auto from_cwd = [&relative](const char* path)
    {
        if (path && path[0] && path[0] != '/')
            relative = true;
    };
    auto from_dirfd = [&](const char* path, uint64_t arg, const std::string& name)
    {
        const int dirfd = static_cast<int>(arg);
        params.args[name] = std::to_string(dirfd);
        if (dirfd == AT_FDCWD)
            from_cwd(path);
        else if (path && path[0] != '/')
        {
            std::string directory = get_filename_from_fd(drakvuf, info, dirfd);
            if (!directory.empty())
                params.args[name + "_path"] = directory;
        }
    };

    // Extract file information based on syscall type
    switch (nr)
    {
        case __NR_read:
        case __NR_write:
        {
            // ssize_t read/write(int fd, void *buf, size_t count)
            int fd = (int)arg0;
            params.file_handle = fd;
            params.args["count"] = std::to_string(arg2);
            params.filename = get_filename_from_fd(drakvuf, info, fd);
            break;
        }

        case __NR_pread64:
        case __NR_pwrite64:
        {
            // ssize_t pread64/pwrite64(int fd, void *buf, size_t count, off_t offset)
            int fd = (int)arg0;
            params.file_handle = fd;
            params.args["count"] = std::to_string(arg2);
            params.args["offset"] = std::to_string(arg3);
            params.filename = get_filename_from_fd(drakvuf, info, fd);
            break;
        }

        case __NR_readv:
        case __NR_writev:
        case __NR_preadv:
        case __NR_pwritev:
        case __NR_preadv2:
        case __NR_pwritev2:
        {
            // ssize_t readv/writev(int fd, const struct iovec *iov, int iovcnt), preadv/pwritev(..., off_t offset)
            int fd = (int)arg0;
            params.file_handle = fd;
            params.args["iovcnt"] = std::to_string(arg2);
            if (nr != __NR_readv && nr != __NR_writev)
                params.args["offset"] = std::to_string((int64_t)arg3);
            params.filename = get_filename_from_fd(drakvuf, info, fd);
            break;
        }

        case __NR_fallocate:
        {
            // int fallocate(int fd, int mode, off_t offset, off_t len)
            int fd = (int)arg0;
            params.file_handle = fd;
            params.args["mode"] = std::to_string(arg1);
            params.args["offset"] = std::to_string((int64_t)arg2);
            params.args["length"] = std::to_string((int64_t)arg3);
            params.filename = get_filename_from_fd(drakvuf, info, fd);
            break;
        }

        case __NR_splice:
        case __NR_copy_file_range:
        {
            // ssize_t splice/copy_file_range(int fd_in, off_t *off_in, int fd_out, off_t *off_out, size_t len, unsigned flags)
            // The record's file is the one written, `in_path` the one it is filled from
            params.args["fd_in"] = std::to_string((int)arg0);
            params.args["fd_out"] = std::to_string((int)arg2);
            params.args["len"] = std::to_string(args[4]);
            params.file_handle = (int)arg2;
            params.filename = get_filename_from_fd(drakvuf, info, (int)arg2);
            if (std::string in = get_filename_from_fd(drakvuf, info, (int)arg0); !in.empty())
                params.args["in_path"] = in;
            break;
        }

        case __NR_open:
        case __NR_creat:
        {
            // int open(const char *pathname, int flags, mode_t mode)
            char* pathname = read_name(arg0);
            if (pathname)
            {
                params.filename = pathname;
                from_cwd(pathname);
                g_free(pathname);
            }
            params.args["flags"] = std::to_string(arg1);
            params.args["mode"] = std::to_string(arg2);
            break;
        }

        case __NR_openat:
        {
            // int openat(int dirfd, const char *pathname, int flags, mode_t mode)
            char* pathname = read_name(arg1);
            from_dirfd(pathname, arg0, "dirfd");
            if (pathname)
            {
                params.filename = pathname;
                g_free(pathname);
            }
            params.args["flags"] = std::to_string(arg2);
            break;
        }

        case __NR_openat2:
        {
            // long openat2(int dirfd, const char *pathname, struct open_how *how, size_t size)
            // How the file is opened is no argument but in the struct, { u64
            // flags, mode, resolve; }. A record without `how_flags` is one
            // whose struct could not be read or is too short for the kernel.
            char* pathname = read_name(arg1);
            from_dirfd(pathname, arg0, "dirfd");
            if (pathname)
            {
                params.filename = pathname;
                g_free(pathname);
            }
            params.args["how"] = std::to_string(arg2);
            uint64_t how[3] = {};
            if (arg3 >= sizeof(how) && read_user_memory(drakvuf, info, arg2, how, sizeof(how)))
            {
                params.args["how_flags"] = std::to_string(how[0]);
                params.args["how_mode"] = std::to_string(how[1]);
                params.args["how_resolve"] = std::to_string(how[2]);
            }
            break;
        }

        case __NR_close:
        {
            // int close(int fd)
            int fd = (int)arg0;
            params.file_handle = fd;
            params.filename = get_filename_from_fd(drakvuf, info, fd);
            break;
        }

        case __NR_lseek:
        {
            // off_t lseek(int fd, off_t offset, int whence)
            int fd = (int)arg0;
            params.file_handle = fd;
            params.args["offset"] = std::to_string((int64_t)arg1);
            params.args["whence"] = std::to_string(arg2);
            params.filename = get_filename_from_fd(drakvuf, info, fd);
            break;
        }

        case __NR_stat:
        case __NR_lstat:
        case __NR_access:
        case __NR_truncate:
        case __NR_unlink:
        case __NR_rmdir:
        case __NR_mkdir:
        case __NR_chmod:
        case __NR_readlink:
        case __NR_chdir:
        {
            // syscalls with (const char *pathname, ...)
            char* pathname = read_name(arg0);
            if (pathname)
            {
                params.filename = pathname;
                from_cwd(pathname);
                g_free(pathname);
            }
            break;
        }

        case __NR_fstat:
        case __NR_ftruncate:
        case __NR_fchmod:
        case __NR_fchown:
        case __NR_fchdir:
        case __NR_dup:
        {
            // syscalls with (int fd, ...)
            int fd = (int)arg0;
            params.file_handle = fd;
            params.filename = get_filename_from_fd(drakvuf, info, fd);
            break;
        }

        case __NR_rename:
        case __NR_link:
        case __NR_symlink:
        {
            // syscalls with (const char *oldpath, const char *newpath)
            char* oldpath = read_name(arg0);
            char* newpath = read_name(arg1);
            if (oldpath)
            {
                params.filename = oldpath;
                // A symlink's target is kept as it is given, relative to
                // the link when it is read
                if (nr != __NR_symlink)
                    from_cwd(oldpath);
                g_free(oldpath);
            }
            if (newpath)
            {
                params.args["newpath"] = newpath;
                from_cwd(newpath);
                g_free(newpath);
            }
            break;
        }

        case __NR_unlinkat:
        case __NR_mkdirat:
        case __NR_fchmodat:
        case __NR_faccessat:
        case __NR_readlinkat:
        {
            // syscalls with (int dirfd, const char *pathname, ...)
            char* pathname = read_name(arg1);
            from_dirfd(pathname, arg0, "dirfd");
            if (pathname)
            {
                params.filename = pathname;
                g_free(pathname);
            }
            break;
        }

        case __NR_renameat:
        case __NR_renameat2:
        case __NR_linkat:
        {
            // syscalls with (int olddirfd, const char *oldpath, int newdirfd, const char *newpath, ...)
            char* oldpath = read_name(arg1);
            from_dirfd(oldpath, arg0, "olddirfd");
            if (oldpath)
            {
                params.filename = oldpath;
                g_free(oldpath);
            }
            char* newpath = read_name(arg3);
            from_dirfd(newpath, arg2, "newdirfd");
            if (newpath)
            {
                params.args["newpath"] = newpath;
                g_free(newpath);
            }
            break;
        }

        case __NR_symlinkat:
        {
            // int symlinkat(const char *target, int newdirfd, const char *linkpath)
            char* target = read_name(arg0);
            if (target)
            {
                params.filename = target;
                g_free(target);
            }
            char* linkpath = read_name(arg2);
            from_dirfd(linkpath, arg1, "newdirfd");
            if (linkpath)
            {
                params.args["newpath"] = linkpath;
                g_free(linkpath);
            }
            break;
        }

        case __NR_mmap:
        {
            // void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset)
            // A file mapped to run from: how a shared object is loaded, by the dynamic linker
            // and by dlopen. It is the only record that names the file a process outside the
            // sample runs code of when it never exec'd it (a preloaded library, a module of
            // PAM or NSS). Anonymous memory and a file mapped as data are not printed: they
            // are every allocation and every read of a file.
            const int fd = static_cast<int>(args[4]);
            if (!maps_code(arg2, arg3) || fd < 0)
                return true;
            params.filename = get_filename_from_fd(drakvuf, info, fd);
            if (params.filename.empty())
                return true;
            params.file_handle = fd;
            params.args["prot"] = std::to_string(arg2);
            params.args["flags"] = std::to_string(arg3);
            break;
        }

        case __NR_memfd_create:
        {
            // int memfd_create(const char *name, unsigned int flags)
            char* name = read_name(arg0);
            if (name)
            {
                params.filename = name;
                g_free(name);
            }
            params.args["flags"] = std::to_string(arg1);
            break;
        }

        case __NR_io_uring_setup:
        {
            // int io_uring_setup(u32 entries, struct io_uring_params *p)
            params.args["entries"] = std::to_string(static_cast<uint32_t>(arg0));
            break;
        }

        case __NR_sendfile:
        {
            // ssize_t sendfile(int out_fd, int in_fd, off_t *offset, size_t count)
            params.args["out_fd"] = std::to_string((int)arg0);
            params.args["in_fd"] = std::to_string((int)arg1);
            params.file_handle = (int)arg1;
            params.args["count"] = std::to_string(arg3);
            params.filename = get_filename_from_fd(drakvuf, info, (int)arg1);
            if (std::string out = get_filename_from_fd(drakvuf, info, (int)arg0); !out.empty())
                params.args["out_path"] = out;
            break;
        }

        case __NR_dup2:
        {
            // int dup2(int oldfd, int newfd)
            params.args["oldfd"] = std::to_string((int)arg0);
            params.args["newfd"] = std::to_string((int)arg1);
            params.file_handle = (int)arg0;
            params.filename = get_filename_from_fd(drakvuf, info, (int)arg0);
            break;
        }

        default:
            // For other file syscalls, just log the syscall name
            break;
    }

    if (relative)
        params.cwd = get_cwd(drakvuf, info);
    // By then it is where the call went
    if (when == at::returned && nr == __NR_chdir && !params.cwd.empty())
        params.filename.swap(params.cwd), params.cwd.clear();
    if (unread)
        params.args["name_unread"] = "1";
    // The first name is FileName, the second one `newpath`
    if (const auto before = names.replaced(0))
        params.args["name_at_call"] = *before;
    if (const auto before = names.replaced(1))
        params.args["newpath_at_call"] = *before;

    // The second time only the names are new
    if (when == at::entry || !unread)
        print_syscall_info(drakvuf, info, syscall_name, &params);
    return !unread;
}

/* ---------------CONSTRUCTOR-------------- */

// The syscalls of 32-bit processes, through the dispatcher the syscalls
// plugin hooks for them
void linux_filetracer::hook_compat_syscalls()
{
    for (const char* dispatcher : linux_compat::dispatchers)
    {
        compat_syscall_hook = createSyscallHook(dispatcher, &linux_filetracer::compat_syscall_cb, dispatcher, UNLIMITED_TTL, true);
        if (compat_syscall_hook)
        {
            PRINT_DEBUG("[FILETRACER] Hooked %s\n", dispatcher);
            return;
        }
    }
    fprintf(stderr, "[FILETRACER] No 32-bit syscall dispatcher found, the files of 32-bit processes are not traced\n");
}

void linux_filetracer::hook_tracer_stops()
{
    this->tracer_stops = std::make_unique<linux_tracer_stops>(*this, "filetracer",
            [this](drakvuf_t drakvuf_, drakvuf_trap_info_t* info, const linux_tracer_stops::call& before)
    {
        call_replaced(drakvuf_, info, before);
    });
    if (this->tracer_stops->available())
        this->tracer_stop_hook = createSyscallHook(linux_tracer_stops::function, &linux_filetracer::tracer_stop_cb, linux_tracer_stops::function, UNLIMITED_TTL, true);
    if (!this->tracer_stop_hook)
        fprintf(stderr, "[FILETRACER] The stops of a traced thread cannot be followed: what a tracer makes of its calls is not traced\n");
}

// A call is kept until it returns for this, so not with --disable-sysret
void linux_filetracer::hook_kernel_names()
{
    if (!this->returns)
        return;

    std::string missing;
    const bool known = drakvuf_get_kernel_struct_member_rva(drakvuf, "filename", "name", &this->filename_name) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "filename", "uptr", &this->filename_uptr);
    for (const auto& function : kernel_name_functions)
    {
        auto hook = known ? createSyscallHook(function.name, &linux_filetracer::kernel_names_cb, function.name, UNLIMITED_TTL, true) : nullptr;
        if (hook)
            this->kernel_name_hooks.push_back(std::move(hook));
        else
            missing += (missing.empty() ? "" : ", ") + std::string(function.name);
    }
    if (!missing.empty())
        fmt::print(this->m_output_format, "filetracer_fail", drakvuf, nullptr,
            keyval("Message", fmt::Qstr("The kernel's own copy of a file name is not looked at in " + missing +
                    ", which the kernel profile lacks: a name in the record of a call can be one that another thread put there for it"))
        );
}

linux_filetracer::linux_filetracer(drakvuf_t drakvuf, bool disable_sysret, output_format_t output) : pluginex(drakvuf, output)
{
    PRINT_DEBUG("[FILETRACER] Initializing Linux filetracer\n");

    if (!drakvuf_get_kernel_struct_members_array_rva(drakvuf, linux_offset_names, this->offsets.size(), this->offsets.data()))
    {
        PRINT_DEBUG("[FILETRACER] Warning: Failed to get some offsets\n");
    }

    // Get required pt_regs offsets (GPRs used for syscall argument reading)
    if (!drakvuf_get_kernel_struct_members_array_rva(drakvuf, linux_pt_regs_names_required,
            __PT_REGS_REQUIRED, this->regs.data()))
    {
        fprintf(stderr, "[FILETRACER] Failed to get required pt_regs offsets, filetracer disabled\n");
        return;
    }

    // Get optional pt_regs offsets (cs/ss may be in anonymous unions on kernel 6.x+)
    if (!drakvuf_get_kernel_struct_members_array_rva(drakvuf, linux_pt_regs_names_optional,
            __PT_REGS_MAX - __PT_REGS_REQUIRED, this->regs.data() + __PT_REGS_REQUIRED))
    {
        fprintf(stderr, "[FILETRACER] Warning: optional pt_regs offsets unavailable (cs/ss)\n");
    }

    if (!disable_sysret)
        returns = std::make_unique<return_tracker<pending_call>>(*this, "filetracer", return_tracker_mode::kernel, "file call return",
                [this](drakvuf_t drakvuf_, drakvuf_trap_info_t* info, pending_call& call)
    {
        syscall_returned(drakvuf_, info, call);
    });

    // Try do_syscall_64 first - reliable on kernel 6.x+ with FRED where
    // x64_sys_call may be called via static_call (bypassing INT3 at entry)
    syscall_hook = createSyscallHook("do_syscall_64", &linux_filetracer::syscall_cb, "do_syscall_64", UNLIMITED_TTL, true);
    if (syscall_hook)
    {
        PRINT_DEBUG("[FILETRACER] Hooked do_syscall_64\n");
        hook_tracer_stops();
        hook_compat_syscalls();
        hook_kernel_names();
        return;  // Success - no need for legacy hooks
    }
    fprintf(stderr, "[FILETRACER] do_syscall_64 hook failed, trying x64_sys_call\n");

    // Fallback to x64_sys_call
    syscall_hook = createSyscallHook("x64_sys_call", &linux_filetracer::syscall_cb, "x64_sys_call", UNLIMITED_TTL, true);
    if (syscall_hook)
    {
        PRINT_DEBUG("[FILETRACER] Hooked x64_sys_call\n");
        hook_compat_syscalls();
        hook_kernel_names();
        return;  // Success - no need for legacy hooks
    }
    fprintf(stderr, "[FILETRACER] x64_sys_call hook failed\n");

    // Fallback to legacy VFS hooks (older kernels)
    PRINT_DEBUG("[FILETRACER] x64_sys_call not available, using legacy VFS hooks\n");

    // File operations hooks
    open_file_hook = createSyscallHook("do_filp_open", &linux_filetracer::open_file_cb);
    read_file_hook = createSyscallHook("vfs_read", &linux_filetracer::read_file_cb);
    write_file_hook = createSyscallHook("vfs_write", &linux_filetracer::write_file_cb);
    close_file_hook = createSyscallHook("filp_close", &linux_filetracer::close_file_cb);
    llseek_file_hook = createSyscallHook("vfs_llseek", &linux_filetracer::llseek_file_cb);
    memfd_create_file_hook = createSyscallHook("__x64_sys_memfd_create", &linux_filetracer::memfd_create_file_cb, "memfd_create");
    mknod_file_hook = createSyscallHook("vfs_mknod", &linux_filetracer::mknod_file_cb);
    rename_file_hook = createSyscallHook("vfs_rename", &linux_filetracer::rename_file_cb);
    truncate_file_hook = createSyscallHook("do_truncate", &linux_filetracer::truncate_file_cb);
    allocate_file_hook = createSyscallHook("vfs_allocate", &linux_filetracer::allocate_file_cb);

    // File attributes change hooks
    chmod_file_hook = createSyscallHook("chmod_common", &linux_filetracer::chmod_file_cb);
    chown_file_hook = createSyscallHook("chown_common", &linux_filetracer::chown_file_cb);
    utimes_file_hook = createSyscallHook("vfs_utimes", &linux_filetracer::utimes_file_cb);
    access_file_hook = createSyscallHook("do_faccessat", &linux_filetracer::access_file_cb);

    // Directory operations hooks
    mkdir_hook = createSyscallHook("vfs_mkdir", &linux_filetracer::mkdir_cb);
    rmdir_hook = createSyscallHook("vfs_rmdir", &linux_filetracer::rmdir_cb);
    chdir_hook = createSyscallHook("set_fs_pwd", &linux_filetracer::chdir_cb);
    chroot_hook = createSyscallHook("set_fs_root", &linux_filetracer::chroot_cb);

    // Link operations hooks
    link_file_hook = createSyscallHook("vfs_link", &linux_filetracer::link_file_cb);
    unlink_file_hook = createSyscallHook("vfs_unlink", &linux_filetracer::unlink_file_cb);
    symbolic_link_file_hook = createSyscallHook("vfs_symlink", &linux_filetracer::symbolic_link_file_cb);
    read_link_hook = createSyscallHook("vfs_readlink", &linux_filetracer::read_link_cb);
}
