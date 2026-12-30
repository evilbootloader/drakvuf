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

#include <glib.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <unistd.h>
#include <array>
#include <cassert>
#include <sstream>
#include <string>
#include <algorithm>
#include <optional>
#include <vector>
#include <iterator>

#include <libinjector/libinjector.h>

#include "plugins/plugins.h"
#include "plugins/output_format.h"

#include "win.h"

using std::ostringstream;
using std::string;
using namespace fileextractor_ns;

static constexpr const char* UNKNOWN_NAME = "<UNKNOWN>";

static constexpr const char* WRITE_LOST =
    "A write is past the extraction cap or could not be stored; the copy is incomplete";

static constexpr const char* EOF_LOST =
    "The end of the file is set past the extraction cap; the copy is incomplete";

/*****************************************************************************
 *                               Hook handlers                               *
 *****************************************************************************/

//
// The group of hooks that detects new tasks - files to dump.
//
event_response_t win_fileextractor::openfile_cb(drakvuf_t drakvuf,
    drakvuf_trap_info_t* info)
{
    if (this->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t desired_access = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t create_options = drakvuf_get_function_argument(drakvuf, info, 6);

    bool append = (desired_access & FILE_APPEND_DATA ) && !(desired_access & WRITE_ACCESS );
    bool del = create_options & FILE_DELETE_ON_CLOSE;

    if (del || append)
        createfile_cb_impl(drakvuf, info, handle, del, append);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t win_fileextractor::createfile_cb(drakvuf_t drakvuf,
    drakvuf_trap_info_t* info)
{
    if (this->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t desired_access = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t create_options = drakvuf_get_function_argument(drakvuf, info, 9);
    bool append = (desired_access & FILE_APPEND_DATA ) && !(desired_access & WRITE_ACCESS );
    bool del = create_options & FILE_DELETE_ON_CLOSE;

    if (del || append)
        createfile_cb_impl(drakvuf, info, handle, del, append);

    return VMI_EVENT_RESPONSE_NONE;
}

void win_fileextractor::createfile_cb_impl(drakvuf_t,
    drakvuf_trap_info_t* info,
    addr_t handle, bool del, bool append)
{
    auto hook = createReturnHook<createfile_result_t>(info,
            &win_fileextractor::createfile_ret_cb);
    if (!hook)
        return;
    auto params = libhook::GetTrapParams<createfile_result_t>(hook->trap_);
    params->handle = handle;
    params->append = append;
    params->del = del;

    follow_to_return(info, createfile_ret_hooks, std::move(hook));
}

void win_fileextractor::follow_to_return(drakvuf_trap_info_t* info,
    pending_returns<std::unique_ptr<libhook::ReturnHook>>& calls,
    std::unique_ptr<libhook::ReturnHook> hook, size_t held)
{
    auto params = libhook::GetTrapParams<PluginResult>(hook->trap_);
    if (const size_t lost = calls.add(make_hook_id(info, params->target_rsp), std::move(hook), held))
        fmt::print(this->format, "fileextractor", drakvuf, nullptr,
            keyval("Event", fmt::Rstr("calls_dropped")),
            keyval("Calls", fmt::Nval(lost)),
            keyval("Reason", fmt::Qstr(std::string("too many calls have not returned: what the oldest wrote is not in the copies")))
        );
}

event_response_t win_fileextractor::createfile_ret_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    auto params_copy = *libhook::GetTrapParams<createfile_result_t>(info);

    auto hook_id = make_hook_id(info, params_copy.target_rsp);
    createfile_ret_hooks.erase(hook_id);

    // Return if NtCreateFile/NtOpenFile failed
    if (info->regs->rax)
        return VMI_EVENT_RESPONSE_NONE;

    uint32_t handle = 0;
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = params_copy.handle
    );

    vmi_lock_guard vmi(drakvuf);
    if (VMI_SUCCESS != vmi_read_32(vmi, &ctx, &handle))
        PRINT_DEBUG("[FILEEXTRACTOR] "
            "Failed to read pHandle at 0x%lx (PID %d, TID %d)\n",
            params_copy.handle,
            params_copy.target_pid,
            params_copy.target_tid);

    if (handle && is_handle_valid(handle))
    {
        // The file was opened just now, so a task of this file object is of one that is gone
        if (auto old = tasks.find(get_file_object(info, handle)); old != tasks.end())
        {
            if (is_task_busy(info, old->second.get(), "Skip NtCreateFile"))
                return VMI_EVENT_RESPONSE_NONE;
            finish_open_task(*old->second);
            remove_task(info, *old->second, nullptr, false);
        }

        auto reason = params_copy.del ?
            task_t::task_reason::del : task_t::task_reason::write;
        if (auto task = get_task(vmi, info, handle, reason))
            task->append = params_copy.append;
    }

    return VMI_EVENT_RESPONSE_NONE;
}

static std::string get_filename(std::string dump_folder, int task_idx, std::string ext)
{
    std::stringstream file;
    file << dump_folder << "/file." << std::setw(6) << std::setfill('0') << task_idx << "." << ext;
    return file.str();
}

static std::string get_data_filename(std::string dump_folder, int task_idx)
{
    return get_filename(dump_folder, task_idx, "mm");
}

static std::string get_metadata_filename(std::string dump_folder, int task_idx)
{
    return get_filename(dump_folder, task_idx, "metadata");
}

/*
 * NTSTATUS ZwSetInformationFile(
 *  HANDLE                 FileHandle,
 *  PIO_STATUS_BLOCK       IoStatusBlock,
 *  PVOID                  FileInformation,
 *  ULONG                  Length,
 *  FILE_INFORMATION_CLASS FileInformationClass
 * );
 *
 * When FileInformationClass is FileDispositionInformation then
 * FileInformation points to:
 * struct _FILE_DISPOSITION_INFORMATION {
 *  BOOLEAN DeleteFile;
 * }
 * in case with FileDispositionInformationEx:
 * typedef struct _FILE_DISPOSITION_INFORMATION_EX {
 * ULONG Flags;
 * }
 *
 */
event_response_t win_fileextractor::setinformation_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    if (drakvuf_lookup_injection(drakvuf, info))
        drakvuf_remove_injection(drakvuf, info);

    auto task = setinformation_cb_get_task(info);
    if (!task)
        return VMI_EVENT_RESPONSE_NONE;

    vmi_lock_guard vmi(drakvuf);

    check_stack_marker(info, vmi, task);

    auto status = dispatch_task(vmi, info, *task);

    if (error::none == status || error::error == status)
    {
        remove_task(info, *task);
        return VMI_EVENT_RESPONSE_NONE;
    }

    if (error::zero_size == status)
    {
        if (this->extract_size && ( task->new_eof > this->extract_size ))
        {
            remove_task(info, *task, "Too big file");
            return VMI_EVENT_RESPONSE_NONE;
        }

        // create new file for later updates
        // save metadata
        if (!task->idx)
            task->idx = ++this->sequence_number;

        auto file = get_data_filename(this->dump_folder, task->idx);
        if (file.empty())
        {
            remove_task(info, *task, "Failed to get file name");
            return VMI_EVENT_RESPONSE_NONE;
        }

        umask(S_IWGRP|S_IWOTH);
        FILE* fp = fopen(file.data(), "a+");
        if (!fp)
        {
            remove_task(info, *task, "Failed to open backing file");
            return VMI_EVENT_RESPONSE_NONE;
        }

        fseek(fp, 0, SEEK_END);
        const uint64_t size = ftell(fp);
        fclose(fp);
        //make bigger file size
        if (size < task->new_eof)
        {
            // Any 64-bit number, and the guest's kernel has not accepted it yet.
            // What is written below the cap is still copied.
            if (!grow_copy(size, task->new_eof, 0))
                mark_incomplete(info, *task, EOF_LOST);
            else if (truncate(file.data(), task->new_eof))
            {
                remove_task(info, *task, "Failed to extend backing file");
                return VMI_EVENT_RESPONSE_NONE;
            }
        }
        save_file_metadata(info, 0, *task);

        task->stage(task_t::stage_t::finished);
        status = error::success;
    }

    if (task_t::stage_t::finished == task->stage())
    {
        // free resourses after extraction and first NtWriteFile result from saved data
        free_resources(info, *task);
        task->extracted = true;
        apply_deferred_writes(info, *task);
        if (task->close_deferred)
            finish_deferred_close(info, *task);
    }

    PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] On NtSetInformationFile handled\n"
        , info->event_uid
        , info->attached_proc_data.pid, info->attached_proc_data.tid
    );

    return VMI_EVENT_RESPONSE_NONE;
}

/*
 * NTSTATUS NtWriteFile(
 *  HANDLE           FileHandle,
 *  HANDLE           Event,
 *  PIO_APC_ROUTINE  ApcRoutine,
 *  PVOID            ApcContext,
 *  PIO_STATUS_BLOCK IoStatusBlock,
 *  VOID             Buffer,
 *  ULONG            Length,
 *  PLARGE_INTEGER   ByteOffset,
 *  PULONG           Key
 * );
 */

event_response_t win_fileextractor::writefile_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    if (drakvuf_lookup_injection(drakvuf, info))
        drakvuf_remove_injection(drakvuf, info);

    // checking the call context
    // if returned from the injected call, then we continue extracting file
    // else we make a new task, or update extracted file
    task_t* task = writefile_cb_get_task(info);
    if (!task)
        return VMI_EVENT_RESPONSE_NONE;

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t str = drakvuf_get_function_argument(drakvuf, info, 6);
    uint32_t len = drakvuf_get_function_argument(drakvuf, info, 7);
    addr_t offset = drakvuf_get_function_argument(drakvuf, info, 8);

    vmi_lock_guard vmi(drakvuf);

    // file extraction
    if (!task->extracted)
    {
        check_stack_marker(info, vmi, task);

        if (task->stage() == task_t::stage_t::pending && is_handle_valid(handle))
        {
            // save data needed to complete the first NtWriteFile
            task->first_len = len;
            task->first_str = str;
            task->first_offset = get_write_position(vmi, info, *task, offset);
        }

        auto status = dispatch_task(vmi, info, *task);

        if (error::none == status || error::error == status)
        {
            remove_task(info, *task);
            return VMI_EVENT_RESPONSE_NONE;
        }

        if (error::zero_size == status)
        {
            // create new file for later updates
            // save metadata
            if (!task->idx)
                task->idx = ++this->sequence_number;

            auto file = get_data_filename(this->dump_folder, task->idx);
            if (file.empty())
            {
                remove_task(info, *task, "Failed to get file name");
                return VMI_EVENT_RESPONSE_NONE;
            }

            umask(S_IWGRP|S_IWOTH);
            FILE* fp = fopen(file.data(), "w");
            if (!fp)
            {
                remove_task(info, *task, "Failed to open backing file");
                return VMI_EVENT_RESPONSE_NONE;
            }

            fclose(fp);
            save_file_metadata(info, 0, *task);

            task->stage(task_t::stage_t::finished);
            status = error::success;
        }

        if (task_t::stage_t::finished == task->stage())
        {
            // free resourses after extraction and first NtWriteFile result from saved data
            free_resources(info, *task);
            task->extracted = true;
            apply_deferred_writes(info, *task);
            hook_write_return(vmi, info, *task, task->first_str, task->first_len, task->first_offset);
            // The handle is gone, so the first write fails in the guest
            if (task->close_deferred)
                finish_deferred_close(info, *task);
        }
    }
    // file update
    else
    {
        hook_write_return(vmi, info, *task, str, len, get_write_position(vmi, info, *task, offset));
    }

    PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] On NtWriteFile handled\n"
        , info->event_uid
        , info->attached_proc_data.pid, info->attached_proc_data.tid
    );

    return VMI_EVENT_RESPONSE_NONE;
}

// Where a write goes, nothing when that could not be read
std::optional<uint64_t> win_fileextractor::get_write_position(vmi_instance_t vmi, drakvuf_trap_info_t* info,
    const task_t& task, addr_t write_offset_addr)
{
    if (task.append)
        return FILE_WRITE_TO_END_OF_FILE;

    uint64_t write_offset = 0;
    if (write_offset_addr && !get_write_offset(vmi, info, write_offset_addr, &write_offset))
        return {};

    // check for special offset
    if (write_offset_addr && (write_offset & 0xffffffff) != FILE_USE_FILE_POINTER_POSITION)
        return write_offset;

    uint64_t currentbyteoffset = 0;
    if (!get_file_object_currentbyteoffset(vmi, info, task.file_obj, &currentbyteoffset))
        return {};
    return currentbyteoffset;
}

void win_fileextractor::hook_write_return(vmi_instance_t vmi, drakvuf_trap_info_t* info,
    task_t& task, uint64_t str, uint64_t len, std::optional<uint64_t> byteoffset)
{
    if (!byteoffset)
    {
        task.changed_unseen = true;
        return;
    }

    // return hook setup
    auto hook = createReturnHook<writefile_result_t>(info,
            &win_fileextractor::writefile_ret_cb);
    if (!hook)
    {
        task.changed_unseen = true;
        return;
    }
    auto params = libhook::GetTrapParams<writefile_result_t>(hook->trap_);

    params->len = len;
    params->str = str;
    params->idx = task.idx;
    params->byteoffset = *byteoffset;
    params->file_obj = task.file_obj;
    params->task_number = task.number;
    params->at_call.take(str, len, [&](addr_t from, uint8_t* to, size_t size)
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = from
        );
        return VMI_SUCCESS == vmi_read(vmi, &ctx, size, to, nullptr);
    }, [](size_t below)
    {
        return g_random_int() % below;
    });

    const size_t held = params->at_call.bytes();
    follow_to_return(info, writefile_ret_hooks, std::move(hook), held);
}

// Another thread writes to the handle while an injected call of the task is in flight.
// The write reaches the file before or after the section view is copied, so its data is
// applied over the copy once the extraction is done (apply_deferred_writes()). Its offset
// is computed here: the task's offset fields belong to the write that started the extraction.
void win_fileextractor::defer_write(vmi_instance_t vmi, drakvuf_trap_info_t* info,
    task_t& task)
{
    addr_t str = drakvuf_get_function_argument(drakvuf, info, 6);
    uint32_t len = drakvuf_get_function_argument(drakvuf, info, 7);
    addr_t write_offset_addr = drakvuf_get_function_argument(drakvuf, info, 8);

    hook_write_return(vmi, info, task, str, len, get_write_position(vmi, info, task, write_offset_addr));
}

void win_fileextractor::apply_deferred_writes(drakvuf_trap_info_t* info, task_t& task)
{
    if (task.idx)
        for (const auto& [offset, data]: task.deferred_writes)
            if (!save_file_chunk_rb(task.idx, offset, data.data(), data.size()))
                mark_incomplete(info, task, WRITE_LOST);

    if (!task.deferred_writes.empty())
        PRINT_DEBUG("[FILEEXTRACTOR] Applied %zu deferred writes: pid %lu, handle %#lx\n"
            , task.deferred_writes.size(), task.pid, task.handle);

    task.forget_deferred(this->deferred_total);
}

// The handle was closed on another thread while an injected call of the task was in
// flight: finish the task like close_cb_handle_extracted() once the extraction is done
void win_fileextractor::finish_deferred_close(drakvuf_trap_info_t* info, task_t& task)
{
    PRINT_DEBUG("[FILEEXTRACTOR] Finish deferred close: pid %lu, handle %#lx\n"
        , task.pid, task.handle);

    task.closed = true;
    calc_checksum(task);
    update_file_metadata(nullptr, task);
    print_file_information(info, task);
    // The registers are this thread's own, the extraction restored them already
    remove_task(info, task, nullptr, false);
}

void win_fileextractor::mark_incomplete(drakvuf_trap_info_t* info, task_t& task, const char* why)
{
    // Said once for a file, however many writes it is about
    if (!task.incomplete)
        print_extraction_failure(info, task.filename, why);
    task.incomplete = true;
}

bool FAILED(unsigned long rax)
{
    return (rax & 0x80000000) != 0;
}

// The caller holds the lock as long as it uses it
file_cache win_fileextractor::open_file_cache(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t file_obj)
{
    const auto read = [vmi, dtb = info->regs->cr3](uint64_t from, void* to, size_t size)
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = dtb,
            .addr = from
        );
        return VMI_SUCCESS == vmi_read(vmi, &ctx, size, to, nullptr);
    };
    uint64_t pointers = 0, area = 0;
    if (!read(file_obj + this->offsets[FILE_OBJECT_SECTIONOBJECTPOINTER], &pointers, sizeof(pointers)) || !pointers ||
        !read(pointers + this->offsets[SECTIONOBJECTPOINTER_DATASECTIONOBJECT], &area, sizeof(area)))
        area = 0;

    const file_cache::layout layout
    {
        .control_area_size = this->control_area_size,
        .control_area = this->offsets[SUBSECTION_CONTROLAREA],
        .base = this->offsets[SUBSECTION_SUBSECTIONBASE],
        .next = this->offsets[SUBSECTION_NEXTSUBSECTION],
        .starting_sector = this->offsets[SUBSECTION_STARTINGSECTOR],
        .ptes = this->offsets[SUBSECTION_PTESINSUBSECTION],
    };
    return file_cache(layout, area, read, [vmi](uint64_t from, void* to, size_t size)
    {
        return VMI_SUCCESS == vmi_read_pa(vmi, from, size, to, nullptr);
    });
}

// Where the data of a write that is done begins in the file. Of one to the file's end only a file object
// that is used by one call at a time knows it: its position is behind the data.
std::optional<uint64_t> win_fileextractor::get_written_position(vmi_instance_t vmi, drakvuf_trap_info_t* info, const writefile_result_t& write)
{
    if ((write.byteoffset & 0xffffffff) != FILE_WRITE_TO_END_OF_FILE)
        return write.byteoffset;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = write.file_obj + this->offsets[FILE_OBJECT_FLAGS]
    );
    uint32_t flags = 0;
    uint64_t end = 0;
    if (VMI_SUCCESS != vmi_read_32(vmi, &ctx, &flags) || !(flags & FO_SYNCHRONOUS_IO) ||
        !get_file_object_currentbyteoffset(vmi, info, write.file_obj, &end) || end < write.len)
        return {};
    return end - write.len;
}

/*
 * The program's buffer is read when the call returns, and the kernel took the data from it before that:
 * another thread can have changed it in between, or while the call was made and back again. What the
 * kernel took is in the file cache. Where that has something else, or has not got it (a file that is
 * written past the cache, none or one in a trace), the file is copied again at its last close. That
 * comparison decides nothing else: what the copy has is what was in the buffer.
 */
event_response_t win_fileextractor::writefile_ret_cb(drakvuf_t drakvuf,
    drakvuf_trap_info_t* info)
{
    // get data from NtWriteFile Buffer and write it to a file with given offset
    auto params_copy = *libhook::GetTrapParams<writefile_result_t>(info);

    auto hook_id = make_hook_id(info, params_copy.target_rsp);
    writefile_ret_hooks.erase(hook_id);

    // Return if NtWriteFile failed
    // False if NT_SUCCESS or NT_INFORMATION returned
    // https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-ntstatus-values

    if (FAILED(info->regs->rax))
        return VMI_EVENT_RESPONSE_NONE;

    uint64_t str = params_copy.str;
    uint64_t len = params_copy.len;
    uint64_t byteoffset = params_copy.byteoffset;
    int idx = params_copy.idx;

    // The task may have started or finished an extraction since the call
    auto task_it = tasks.find(params_copy.file_obj);
    task_t* task = nullptr;
    if (task_it != tasks.end() && task_it->second->number == params_copy.task_number)
        task = task_it->second.get();

    bool same = true;
    size_t page = 0, looked_at = 0;
    vmi_lock_guard vmi(drakvuf);
    auto cache = open_file_cache(vmi, info, params_copy.file_obj);
    auto cached = file_cache::found::same;
    const auto position = get_written_position(vmi, info, params_copy);
    const bool look = task && !this->is32bit && !this->trust.is_lost();
    const auto compare = [&](const uint8_t* data, size_t size)
    {
        same = params_copy.at_call.same(page++, data, size) && same;
        if (look)
            cached = std::max(cached, position ? cache.compare(*position + looked_at, data, size) : file_cache::found::absent);
        looked_at += size;
    };
    const auto is_what_was_written = [&]
    {
        if (look && looked_at && this->trust.count(cached == file_cache::found::same))
            fmt::print(this->format, "fileextractor", drakvuf, nullptr,
                keyval("Event", fmt::Rstr("not_tracked")),
                keyval("Reason", fmt::Qstr("nothing that was written is found in this Windows' file cache: a buffer that is changed "
                        "during a write, and back before it returns, is not seen"))
            );
        return same && cached == file_cache::found::same;
    };
    if (task && task->injection_in_flight())
    {
        if (!task->room_to_defer(len, this->deferred_total))
        {
            if (!task->deferred_dropped)
                print_extraction_failure(info, task->filename,
                    "Writes during extraction exceeded the deferred-write cap; the copy is incomplete");
            task->deferred_dropped = true;
            task->incomplete = true;
            task->changed_unseen = true;
            PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] Dropped a deferred NtWriteFile of %" PRIu64 " bytes\n"
                , info->event_uid
                , info->attached_proc_data.pid, info->attached_proc_data.tid, len
            );
            return VMI_EVENT_RESPONSE_NONE;
        }
        const bool read = read_mem_chunks(info->regs->cr3, str, byteoffset, len,
                [&](uint64_t chunk_offset, const uint8_t* data, size_t chunk_size)
        {
            compare(data, chunk_size);
            task->defer(chunk_offset, data, chunk_size, this->deferred_total);
        });
        if (!is_what_was_written() || !read)
            task->changed_unseen = true;
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] Deferred NtWriteFile return\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
        );
        return VMI_EVENT_RESPONSE_NONE;
    }

    if (task && task->idx)
        idx = task->idx;
    if (!idx)
        return VMI_EVENT_RESPONSE_NONE;

    // Before up to 4 GiB of the guest are mapped
    bool stored = len <= MAX_FILE_BYTES;
    const bool read = !stored || read_mem_chunks(info->regs->cr3, str, byteoffset, len,
            [&](uint64_t chunk_offset, const uint8_t* data, size_t chunk_size)
    {
        compare(data, chunk_size);
        stored = stored && save_file_chunk_rb(idx, chunk_offset, data, chunk_size);
    });
    if (task && !stored)
        mark_incomplete(info, *task, WRITE_LOST);
    // The kernel has it, or had something else, and so has the file when it is closed
    if (task && (!is_what_was_written() || !read))
        task->changed_unseen = true;

    PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] On NtWriteFile return handled\n"
        , info->event_uid
        , info->attached_proc_data.pid, info->attached_proc_data.tid
    );

    return VMI_EVENT_RESPONSE_NONE;
}


/*
 * NTSTATUS NtCreateSection(
 *  PHANDLE            SectionHandle,
 *  ACCESS_MASK        DesiredAccess,
 *  POBJECT_ATTRIBUTES ObjectAttributes,
 *  PLARGE_INTEGER     MaximumSize,
 *  ULONG              SectionPageProtection,
 *  ULONG              AllocationAttributes,
 *  HANDLE             FileHandle
 * );
 *
 * NtCreateSectionEx has two arguments more after these. What is written through a view of
 * the section is a write to memory that no hook sees, so the file is copied when it is closed.
 * The access asked for is no condition: a duplicate of the handle can have more.
 */
event_response_t win_fileextractor::createsection_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    if (this->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    // A view cannot be written to beyond what this allows, and one of an image not into the file
    uint32_t protection = drakvuf_get_function_argument(drakvuf, info, 5);
    if (!(protection & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)))
        return VMI_EVENT_RESPONSE_NONE;

    handle_t handle = drakvuf_get_function_argument(drakvuf, info, 7);
    if (!is_handle_valid(handle) || (drakvuf_get_function_argument(drakvuf, info, 6) & SEC_IMAGE))
        return VMI_EVENT_RESPONSE_NONE;

    if (auto task = follow_unseen_change(info, handle, task_t::task_reason::createsection))
        task->mapped = true;
    return VMI_EVENT_RESPONSE_NONE;
}

// Writes from many buffers at once. Its arguments are NtWriteFile's, but for a list of the buffers.
event_response_t win_fileextractor::writefilegather_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    if (!this->is_stopping())
        follow_unseen_change(info, drakvuf_get_function_argument(drakvuf, info, 1), task_t::task_reason::write);
    return VMI_EVENT_RESPONSE_NONE;
}

// NtCopyFileChunk(SourceHandle, DestHandle, ...), since Windows 11 22H2: the data does not leave the kernel
event_response_t win_fileextractor::copyfilechunk_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    if (!this->is_stopping())
        follow_unseen_change(info, drakvuf_get_function_argument(drakvuf, info, 2), task_t::task_reason::write);
    return VMI_EVENT_RESPONSE_NONE;
}

// The file is or will be written to in a way that has no data here: it is copied at its last close,
// also when there is a copy of what it was before
task_t* win_fileextractor::follow_unseen_change(drakvuf_trap_info_t* info, handle_t handle,
    task_t::task_reason reason)
{
    if (!is_handle_valid(handle))
        return nullptr;

    vmi_lock_guard vmi(drakvuf);
    auto task = get_task(vmi, info, handle, reason);
    if (task)
        task->changed_unseen = true;
    return task;
}

//
// Dumps file on last handle close.
//
event_response_t win_fileextractor::close_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    void* injection = drakvuf_lookup_injection(drakvuf, info);
    if (injection && injection != info->trap)
    {
        // We are inside an injection started by another trap (e.g. the
        // ZwClose(section_handle) injected by setinformation_cb / writefile_cb
        // at the end of the extraction pipeline reaches NtClose via
        // KiSystemCall64). That trap owns the task and will finalize it on
        // the injection return, so we must not touch the task here.
        return VMI_EVENT_RESPONSE_NONE;
    }
    if (injection)
        drakvuf_remove_injection(drakvuf, info);

    auto task = close_cb_get_task(info);
    if (!task)
        return VMI_EVENT_RESPONSE_NONE;

    // check that the file has not been extracted
    if (!task->extracted)
        close_cb_handle_unextracted(info, task);
    else
        close_cb_handle_extracted(info, task);

    PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] On NtClose handled\n"
        , info->event_uid
        , info->attached_proc_data.pid, info->attached_proc_data.tid
    );

    return VMI_EVENT_RESPONSE_NONE;
}

/*****************************************************************************
 *                                Dispatchers                                *
 *****************************************************************************/

win_fileextractor::error win_fileextractor::dispatch_task(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    task.on_return = task.injection_in_flight();

    // While the plugin stops, an extraction past the timeout ends at the return of
    // its current call instead of injecting the next one. DRAKVUF exits when its own
    // stop wait runs out, and a call still in the guest then returns to a frame
    // nothing restores.
    if (task.on_return && timeout && is_stopping() &&
        g_get_real_time() / G_USEC_PER_SEC - begin_stop_at > timeout)
    {
        print_extraction_failure(info, task.filename, "Timeout");
        task.incomplete = true;
        if (task.idx)
            update_file_metadata(info, task);
        return error::error;
    }

    error status = error::error;
    switch (task.stage())
    {
        case task_t::stage_t::pending:
            status = dispatch_pending(vmi, info, task);
            break;
        case task_t::stage_t::queryvolumeinfo:
            status = dispatch_queryvolumeinfo(vmi, info, task);
            break;
        case task_t::stage_t::queryinfo:
            status = dispatch_queryinfo(vmi, info, task);
            break;
        case task_t::stage_t::createsection:
            status = dispatch_createsection(vmi, info, task);
            break;
        case task_t::stage_t::mapview:
            status = dispatch_mapview(vmi, info, task);
            break;
        case task_t::stage_t::allocate_pool:
            status = dispatch_allocate_pool(vmi, info, task);
            break;
        case task_t::stage_t::memcpy:
            status = dispatch_memcpy(vmi, info, task);
            break;
        case task_t::stage_t::unmapview:
            status = dispatch_unmapview(vmi, info, task);
            break;
        case task_t::stage_t::close_handle:
            status = dispatch_close_handle(vmi, info, task);
            break;
        case task_t::stage_t::finished:
            break;
    }
    return status;
}

win_fileextractor::error win_fileextractor::dispatch_pending(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    // Saved first: the caller restores them on every error, a new task has none yet
    // and a task restarted at close has those of an earlier extraction
    memcpy(&task.target.regs, info->regs, sizeof(x86_registers_t));

    // do not start dumping new file
    if (this->is_stopping())
        return error::none;

    if (!get_file_object_flags(info, vmi, task.handle, &task.fo_flags))
        return error::error;

    // The type ZwQueryVolumeInformationFile reports, read from the file object without
    // injecting it. Most writes go to named pipes and the null device.
    uint32_t device_type = 0;
    if (get_file_device_type(vmi, info, task.handle, &device_type) &&
        FILE_DEVICE_DISK != device_type)
        return stop_on_device_type(info, task, device_type);

    task.target_process_base = info->attached_proc_data.base_addr;
    task.target.ret_pid = info->attached_proc_data.pid;
    task.target.ret_tid = info->attached_proc_data.tid;

    if (!inject_queryvolumeinfo(info, vmi, task))
        return error::error;

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_queryvolumeinfo(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        ostringstream msg;
        msg << "ZwQueryVolumeInformationFile failed with status 0x"
            << std::hex << info->regs->rax;

        print_extraction_failure(info, task.filename, msg.str());
        return error::error;
    }
    else
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = task.queryvolumeinfo.out
        );

        struct FILE_FS_DEVICE_INFORMATION dev_info = {};
        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(struct FILE_FS_DEVICE_INFORMATION),
                    &dev_info,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwQueryVolumeInformationFile] "
                "Failed to read FsDeviceInformation\n");
            return error::error;
        }

        if (FILE_DEVICE_DISK != dev_info.device_type)
            return stop_on_device_type(info, task, dev_info.device_type);

        if (!is_handle_of(info, task) || !inject_queryinfo(info, vmi, task))
            return error::error;
    }

    return error::success;
}

// Files that are not on a disk are not extracted. The message names
// ZwQueryVolumeInformationFile however the type was read, so the record stays the same.
win_fileextractor::error win_fileextractor::stop_on_device_type(drakvuf_trap_info_t* info,
    task_t& task,
    uint32_t device_type)
{
    ostringstream msg;
    msg << "ZwQueryVolumeInformationFile stop processing device type " << device_type;

    print_extraction_failure(info, task.filename, msg.str());
    task.stage(task_t::stage_t::finished);
    return error::none;
}

win_fileextractor::error win_fileextractor::dispatch_queryinfo(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        ostringstream msg;
        msg << "ZwQueryInformationFile failed with status 0x"
            << std::hex << info->regs->rax;

        print_extraction_failure(info, task.filename, msg.str());
        return error::error;
    }
    else
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = task.queryvolumeinfo.out
        );

        struct FILE_STANDARD_INFORMATION dev_info = {};
        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(dev_info),
                    &dev_info,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwQueryInformationFile] "
                "Failed to read FsDeviceInformation\n");
            return error::error;
        }

        if (0 == dev_info.end_of_file)
            return error::zero_size;

        task.file_size = dev_info.end_of_file;

        if (this->extract_size && ( task.file_size > this->extract_size ))
        {
            print_extraction_failure(info, task.filename, "Too big file");
            return error::error;
        }

        // The beginning of a padded program says what it is
        if (task.file_size > MAX_FILE_BYTES)
        {
            mark_incomplete(info, task, "The file is larger than the per-file extraction cap; the copy is cut there");
            task.file_size = MAX_FILE_BYTES;
        }
        if (!grow_copy(0, 0, task.file_size))
        {
            print_extraction_failure(info, task.filename, "Per-trace extraction cap reached; the file is not extracted");
            return error::error;
        }

        if (!is_handle_of(info, task) || !inject_createsection(info, vmi, task))
            return error::error;
    }

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_createsection(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        ostringstream msg;
        msg << "ZwCreateSection failed with status 0x"
            << std::hex << info->regs->rax;
        print_extraction_failure(info, task.filename, msg.str());
        return error::error;
    }
    else
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = task.createsection.handle
        );

        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(task.section_handle),
                    &task.section_handle,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwCreateSection] "
                "Failed to read section handle\n");
            return error::error;
        }

        if (!inject_mapview(info, vmi, task))
            return error::error;
    }

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_mapview(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        ostringstream msg;
        msg << "ZwMapViewOfSection failed with status 0x"
            << std::hex << info->regs->rax;
        print_extraction_failure(info, task.filename, msg.str());
        // Nothing more is injected: the caller restores the registers
        return error::error;
    }
    else
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = task.mapview.base
        );

        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(task.view_base),
                    &task.view_base,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwMapViewOfSection] "
                "Failed to read view base\n");
            return error::error;
        }

        // TODO Why to read this field? Add check for size?
        ctx.addr = task.mapview.size;
        uint64_t view_size = 0;
        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(view_size),
                    &view_size,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwMapViewOfSection] "
                "Failed to read view size\n");
            return error::error;
        }

        // TODO Why to allocate pool at this stage? May be earlier?
        // The task has one already from its second chunk on
        if (!task.pool)
            task.pool = pools.take();
        if (!task.pool)
        {
            if (!inject_allocate_pool(info, vmi, task))
                return error::error;
        }
        else if (!inject_memcpy(info, vmi, task))
            return error::error;
    }

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_allocate_pool(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        task.pool = info->regs->rax;
        pools.add_taken(task.pool);
        // TODO Check why I have done in old version?
        // if (!inject_unmapview(info, vmi, task))
        //     return error::error;
        if (!inject_memcpy(info, vmi, task))
            return error::error;
    }
    else
    {
        print_extraction_failure(info,
            task.filename,
            "ExAllocatePoolWithTag failed to allocate pool");
        return error::error;
    }

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_memcpy(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (!task.idx)
        task.idx = ++this->sequence_number;
    read_vm(vmi, info, task);
    task.file_offset += task.bytes_to_read;
    if (task.file_offset >= task.file_size)
        save_file_metadata(info, 0, task);

    if (!inject_unmapview(info, vmi, task))
        return error::error;

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_unmapview(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (task.file_offset < task.file_size)
    {
        if (!inject_mapview(info, vmi, task))
            return error::error;
    }
    else if (!inject_close_handle(info, vmi, task))
        return error::error;

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_close_handle(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    task.stage(task_t::stage_t::finished);

    return error::success;
}

/*****************************************************************************
 *                             Injection helpers                             *
 *****************************************************************************/

bool win_fileextractor::inject_queryvolumeinfo(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    info->regs->rsp = task.target.regs.rsp;

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 5> args{};
    struct IO_STATUS_BLOCK_32 io_status_block_32 = {};
    struct IO_STATUS_BLOCK_64 io_status_block_64 = {};
    struct FILE_FS_DEVICE_INFORMATION dev_info = {};

    init_int_argument(&args[0], task.handle);
    if (is32bit)
        init_struct_argument(&args[1], io_status_block_32);
    else
        init_struct_argument(&args[1], io_status_block_64);
    init_struct_argument(&args[2], dev_info);
    init_int_argument(&args[3], sizeof(dev_info));
    init_int_argument(&args[4], FileFsDeviceInformation);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->queryvolumeinfo_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;
    task.queryvolumeinfo.out = args[2].data_on_stack;

    task.stage(task_t::stage_t::queryvolumeinfo);
    return true;
}

bool win_fileextractor::inject_queryinfo(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    info->regs->rsp = task.target.regs.rsp;

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 5> args{};
    struct IO_STATUS_BLOCK_32 io_status_block_32 = {};
    struct IO_STATUS_BLOCK_64 io_status_block_64 = {};
    struct FILE_STANDARD_INFORMATION dev_info = {};

    init_int_argument(&args[0], task.handle);
    if (is32bit)
        init_struct_argument(&args[1], io_status_block_32);
    else
        init_struct_argument(&args[1], io_status_block_64);
    init_struct_argument(&args[2], dev_info);
    init_int_argument(&args[3], sizeof(dev_info));
    init_int_argument(&args[4], FileStandardInformation);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->queryinfo_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;
    task.queryinfo.out = args[2].data_on_stack;

    task.stage(task_t::stage_t::queryinfo);
    return true;
}

bool win_fileextractor::inject_createsection(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    info->regs->rsp = task.target.regs.rsp;

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 7> args{};
    handle_t section_handle = 0;
    struct _LARGE_INTEGER max_size = { 0 };
    max_size.QuadPart = task.file_size;

    init_struct_argument(&args[0], section_handle); // SectionHandle
    init_int_argument(&args[1], 0xf0005); // DesiredAccess = SECTION_MAP_READ | SECTION_QUERY
    init_int_argument(&args[2], 0); // ObjectAttributes = 0
    init_struct_argument(&args[3], max_size); // MaximumSize = 0
    init_int_argument(&args[4], 2); // SectionPageProtection = PAGE_READONLY
    init_int_argument(&args[5], 0x8000000); // AllocationAttributes = SEC_COMMIT
    init_int_argument(&args[6], task.handle); // FileHandle

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->createsection_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;
    task.createsection.handle = args[0].data_on_stack;

    task.stage(task_t::stage_t::createsection);
    return true;
}

bool win_fileextractor::inject_mapview(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    info->regs->rsp = task.target.regs.rsp;

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 10> args{};
    uint64_t base = 0;
    struct _LARGE_INTEGER offset = { 0 };
    offset.QuadPart = task.file_offset;
    uint64_t view_size = std::min(task.file_size - task.file_offset, BYTES_TO_READ);

    init_int_argument   (&args[0], task.section_handle); // SectionHandle
    init_int_argument   (&args[1], 0xffffffffffffffff); // ProcessHandle = current process pseudo handle
    init_struct_argument(&args[2], base); // BaseAddress
    init_int_argument   (&args[3], 0); // ZeroBits
    init_int_argument   (&args[4], 0); // CommitSize
    init_struct_argument(&args[5], offset); // SectionOffset
    init_struct_argument(&args[6], view_size); // ViewSize
    init_int_argument   (&args[7], 1); // InheritDisposition
    init_int_argument   (&args[8], 0); // AllocationType
    init_int_argument   (&args[9], 2); // Win32Protect

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->mapview_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;
    task.mapview.base = args[2].data_on_stack;
    task.mapview.size = args[6].data_on_stack;

    task.stage(task_t::stage_t::mapview);
    return true;
}

bool win_fileextractor::inject_allocate_pool(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    info->regs->rsp = task.target.regs.rsp;

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 3> args{};
    init_int_argument(&args[0], 0); // NonPagedPool
    init_int_argument(&args[1], BYTES_TO_READ);
    init_int_argument(&args[2], 0);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->exallocatepool_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;

    task.stage(task_t::stage_t::allocate_pool);
    return true;
}

bool win_fileextractor::inject_memcpy(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    info->regs->rsp = task.target.regs.rsp;

    task.bytes_to_read = std::min(task.file_size - task.file_offset, BYTES_TO_READ);

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 3> args{};
    init_int_argument(&args[0], task.pool);
    init_int_argument(&args[1], task.view_base);
    init_int_argument(&args[2], task.bytes_to_read);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->memcpy_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;

    task.stage(task_t::stage_t::memcpy);
    return true;
}

bool win_fileextractor::inject_unmapview(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    info->regs->rsp = task.target.regs.rsp;

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 2> args{};

    init_int_argument(&args[0], 0xffffffffffffffff); // current process pseudo handle
    init_int_argument(&args[1], task.view_base);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->unmapview_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;

    task.stage(task_t::stage_t::unmapview);
    return true;
}

bool win_fileextractor::inject_close_handle(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    info->regs->rsp = task.target.regs.rsp;

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 1> args{};

    init_int_argument(&args[0], task.section_handle);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->close_handle_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;

    task.stage(task_t::stage_t::close_handle);
    return true;
}

/*****************************************************************************
 *                                 Routines                                  *
 *****************************************************************************/

void win_fileextractor::check_stack_marker(
    drakvuf_trap_info_t* info,
    vmi_lock_guard& vmi,
    task_t* task)
{
    if (task->stage() != task_t::stage_t::pending &&
        task->stage() != task_t::stage_t::finished)
    {
        ACCESS_CONTEXT(ctx);
        ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
        ctx.dtb = info->regs->cr3;
        ctx.addr = task->stack_marker_va();
        uint64_t stack_marker;

        if ( VMI_SUCCESS == vmi_read_64(vmi, &ctx, &stack_marker) &&
            stack_marker != task->stack_marker())
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] [%d:%d] "
                "Stack marker check failed at %#lx: "
                "expected %#lx, result %#lx\n"
                , info->event_uid
                , info->attached_proc_data.pid, info->attached_proc_data.tid
                , task->target.ret_pid, (int)task->stage()
                , task->stack_marker_va(), task->stack_marker(), stack_marker
            );
        }
    }
}

// The file object a handle is open on now, 0 when there is none
addr_t win_fileextractor::get_file_object(drakvuf_trap_info_t* info, handle_t handle)
{
    addr_t obj = drakvuf_get_obj_by_caller_handle(drakvuf, info,
            info->attached_proc_data.base_addr,
            handle);
    return obj ? obj + this->offsets[OBJECT_HEADER_BODY] : 0;
}

// The handle an extraction goes through is the guest's: another thread can close it meanwhile, and
// then its number is another file's
bool win_fileextractor::is_handle_of(drakvuf_trap_info_t* info, const task_t& task)
{
    if (get_file_object(info, task.handle) == task.file_obj)
        return true;

    print_extraction_failure(info, task.filename, "The handle was closed while the file was read; the file is not extracted");
    return false;
}

// Whether a program has a section of the file, or a view of one, when its last handle is closed. It can
// write to the file with it still. Whose it is and whether it is for writing is not known.
bool win_fileextractor::is_still_mapped(vmi_instance_t vmi, drakvuf_trap_info_t* info, const task_t& task)
{
    if (!this->user_references)
        return false;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = task.file_obj + this->offsets[FILE_OBJECT_SECTIONOBJECTPOINTER]
    );
    addr_t pointers = 0, area = 0;
    uint32_t references = 0;
    if (VMI_SUCCESS != vmi_read_addr(vmi, &ctx, &pointers) || !pointers)
        return false;
    ctx.addr = pointers + this->offsets[SECTIONOBJECTPOINTER_DATASECTIONOBJECT];
    if (VMI_SUCCESS != vmi_read_addr(vmi, &ctx, &area) || !area)
        return false;
    ctx.addr = area + this->user_references;
    return VMI_SUCCESS == vmi_read_32(vmi, &ctx, &references) && references;
}

bool win_fileextractor::get_file_object_handle_count(drakvuf_trap_info_t* info,
    addr_t file,
    uint64_t* handle_count)
{
    if (!handle_count)
        return false;

    addr_t handles = file - this->offsets[OBJECT_HEADER_BODY] + this->offsets[OBJECT_HEADER_HANDLE_COUNT];

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.addr = handles;
    ctx.dtb = info->regs->cr3;

    uint64_t handles_value = 0;
    bool success = (VMI_SUCCESS == drakvuf_read_addr(drakvuf,
                info,
                &ctx,
                &handles_value));
    if (success)
        *handle_count = handles_value;

    return success;
}

// The type of the device the file object was opened on, read from guest memory
bool win_fileextractor::get_file_device_type(vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    handle_t handle,
    uint32_t* device_type)
{
    addr_t obj = drakvuf_get_obj_by_caller_handle(drakvuf, info,
            info->attached_proc_data.base_addr,
            handle);
    if (!obj)
        return false;

    addr_t file = obj + this->offsets[OBJECT_HEADER_BODY];

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = file + this->offsets[FILE_OBJECT_DEVICEOBJECT]
    );

    addr_t device = 0;
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &device) || !device)
        return false;

    ctx.addr = device + this->offsets[DEVICE_OBJECT_DEVICETYPE];
    return VMI_SUCCESS == vmi_read_32(vmi, &ctx, device_type);
}

bool win_fileextractor::get_file_object_flags(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    handle_t handle,
    uint64_t* flags)
{
    addr_t obj = drakvuf_get_obj_by_caller_handle(drakvuf, info,
            info->attached_proc_data.base_addr,
            handle);
    if (!obj)
        return false; // Break operatioin to not crash VM

    addr_t file = obj + this->offsets[OBJECT_HEADER_BODY];
    addr_t fileflags = file + this->offsets[FILE_OBJECT_FLAGS];

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.addr = fileflags;
    ctx.dtb = info->regs->cr3;

    uint32_t flags_value;
    bool success = (VMI_SUCCESS == vmi_read_32(vmi, &ctx, &flags_value));
    if (success && flags) *flags = flags_value;
    return success;
}

std::string win_fileextractor::get_file_name(vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    addr_t handle,
    addr_t* out_file,
    addr_t* out_filetype)
{
    std::string unknown{UNKNOWN_NAME};
    addr_t obj = drakvuf_get_obj_by_caller_handle(drakvuf, info,
            info->attached_proc_data.base_addr,
            handle);

    if (!obj)
        return unknown;

    addr_t file = obj + this->offsets[OBJECT_HEADER_BODY];
    addr_t filename = file + this->offsets[FILE_OBJECT_FILENAME];
    addr_t filetype = file + this->offsets[FILE_OBJECT_TYPE];

    if (out_file)
        *out_file = file;

    if (out_filetype)
        *out_filetype = filetype;

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.addr = filetype;
    ctx.dtb = info->regs->cr3;

    uint8_t type = 0;
    if (VMI_FAILURE == vmi_read_8(vmi, &ctx, &type))
        return unknown;

    if (type != 5)
        return unknown;

    unicode_string_t* filename_us = drakvuf_read_unicode(drakvuf,
            info,
            filename);
    if (!filename_us) return unknown;
    std::string ret = {(const char*)filename_us->contents};
    vmi_free_unicode_str(filename_us);
    return ret;
}

bool win_fileextractor::get_file_object_currentbyteoffset(vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    addr_t file,
    uint64_t* currentbyteoffset)
{
    addr_t fileflags = file + this->offsets[FILE_OBJECT_CURRENTBYTEOFFSET];

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.addr = fileflags;
    ctx.dtb = info->regs->cr3;

    uint64_t offset_value;
    bool success = (VMI_SUCCESS == vmi_read_64(vmi, &ctx, &offset_value));
    if (success && currentbyteoffset) *currentbyteoffset = offset_value;
    return success;
}

bool win_fileextractor::get_write_offset(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t offset_addr, uint64_t* write_offset)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = offset_addr
    );
    bool success = (VMI_SUCCESS == vmi_read_64(vmi, &ctx, write_offset));
    return success;
}

void win_fileextractor::print_file_information(drakvuf_trap_info_t* info,
    task_t& task)
{
    std::string flags = parse_flags(task.fo_flags, fo_flags_map, this->format);
    std::string r;
    switch (task.reason)
    {
        case task_t::task_reason::write:
            r = "WriteFile";
            break;
        case task_t::task_reason::createsection:
            r = "CreateSection";
            break;
        case task_t::task_reason::del:
            r = "DeleteFile";
            break;
        default:
            r = "Unknown";
            break;
    }

    std::optional<fmt::Qstr<std::string>> file_sha256;
    if (!task.file_sha256.empty())
        file_sha256 = task.file_sha256;

    fmt::print(this->format, "fileextractor", drakvuf, info,
        keyval("FileName", fmt::Estr(task.filename)),
        keyval("Size", fmt::Nval(task.file_size)),
        keyval("FileHash", file_sha256),
        keyval("Flags", fmt::Xval(task.fo_flags)),
        flagsval("FlagsExpanded", flags),
        keyval("SeqNum", fmt::Nval(task.idx)),
        keyval("Reason", fmt::Qstr(r)),
        keyval("isClosed", fmt::Nval(task.closed))
    );
}

void win_fileextractor::print_plugin_close_information(drakvuf_trap_info_t* info,
    task_t& task)
{
    std::string flags = parse_flags(task.fo_flags, fo_flags_map, this->format);
    std::string r;
    switch (task.reason)
    {
        case task_t::task_reason::write:
            r = "WriteFile";
            break;
        case task_t::task_reason::createsection:
            r = "CreateSection";
            break;
        case task_t::task_reason::del:
            r = "DeleteFile";
            break;
        default:
            r = "Unknown";
            break;
    }

    std::optional<fmt::Qstr<std::string>> file_sha256;
    if (!task.file_sha256.empty())
        file_sha256 = task.file_sha256;

    fmt::print(this->format, "fileextractor_close", drakvuf, info,
        keyval("Time", TimeVal{UNPACK_TIMEVAL(g_get_real_time())}),
        keyval("ProcessName", fmt::Qstr(task.process_name)),
        keyval("PID", fmt::Nval(task.pid)),
        keyval("PPID", fmt::Nval(task.ppid)),
        keyval("FileName", fmt::Estr(task.filename)),
        keyval("Size", fmt::Nval(task.file_size)),
        keyval("FileHash", file_sha256),
        keyval("Flags", fmt::Xval(task.fo_flags)),
        flagsval("FlagsExpanded", flags),
        keyval("SeqNum", fmt::Nval(task.idx)),
        keyval("Reason", fmt::Qstr(r)),
        keyval("isClosed", fmt::Nval(task.closed))
    );
}

void win_fileextractor::calc_checksum(task_t& task)
{
    auto file = get_data_filename(this->dump_folder, task.idx);
    if (file.empty())
        return;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "r");
    if (!fp)
        return;

    fseek(fp, 0, SEEK_END);
    uint64_t size = ftell(fp);

    task.file_size = size;
    if (this->hash_size && ( task.file_size > this->hash_size ))
    {
        fclose(fp);
        PRINT_DEBUG("[FILEEXTRACTOR] Too big file to calculate hash\n");
        return;
    }

    fseek(fp, 0, SEEK_SET);
    char* list = new char[4096];
    int  numread;
    GChecksum* checksum = nullptr;
    checksum = g_checksum_new(G_CHECKSUM_SHA256);

    do
    {
        numread = fread(list, sizeof(char), 4096, fp );
        g_checksum_update(checksum, (const unsigned char*)list, numread);
    } while ((uint64_t)ftell(fp) < size);

    task.file_size = size;
    task.file_sha256 = g_checksum_get_string(checksum);
    g_checksum_free(checksum);
    delete [] list;
    fclose(fp);
    return;
}

void win_fileextractor::print_extraction_failure(drakvuf_trap_info_t* info,
    const string& filename,
    const string& message)
{
    fmt::print(this->format, "fileextractor_fail", drakvuf, info,
        keyval("FileName", fmt::Estr(filename)),
        keyval("Message", fmt::Qstr(message))
    );
}

// As above, of a file that is given up in another process's event, or in none
void win_fileextractor::print_task_failure(const task_t& task, const char* message)
{
    fmt::print(this->format, "fileextractor_fail", drakvuf, nullptr,
        keyval("TimeStamp", TimeVal{UNPACK_TIMEVAL(g_get_real_time())}),
        keyval("PID", fmt::Nval(task.pid)),
        keyval("PPID", fmt::Nval(task.ppid)),
        keyval("ProcessName", fmt::Estr(task.process_name)),
        keyval("FileName", fmt::Estr(task.filename)),
        keyval("Message", fmt::Qstr(message))
    );
}

void win_fileextractor::print_extraction_exclusion(drakvuf_trap_info_t* info,
    const std::string& filename)
{
    fmt::print(this->format, "fileextractor_skip", drakvuf, info,
        keyval("FileName", fmt::Estr(filename)),
        keyval("Message", fmt::Qstr("Excluded by filter"))
    );
}

void win_fileextractor::save_file_metadata(drakvuf_trap_info_t* info,
    addr_t control_area,
    task_t& task)
{
    auto file = get_metadata_filename(this->dump_folder, task.idx);
    if (file.empty())
        return;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "w");
    if (!fp)
        return;

    json_object* jobj = json_object_new_object();
    if (!jobj)
    {
        fclose(fp);
        return;
    }

    json_object_object_add(jobj,
        "FileName",
        json_object_new_string(task.filename.data()));

    json_object_object_add(jobj,
        "FileSize",
        json_object_new_int64(task.file_size));

    json_object_object_add(jobj,
        "FileFlags",
        json_object_new_string_fmt("0x%lx (%s)",
            task.fo_flags,
            parse_flags(task.fo_flags, fo_flags_map, OUTPUT_DEFAULT, "0").c_str()));

    json_object_object_add(jobj,
        "SequenceNumber",
        json_object_new_int(task.idx));

    json_object_object_add(jobj,
        "ControlArea",
        json_object_new_string_fmt("0x%lx", control_area));

    json_object_object_add(jobj,
        "PID",
        json_object_new_int64(static_cast<uint64_t>(info->attached_proc_data.pid)));

    json_object_object_add(jobj,
        "PPID",
        json_object_new_int64(static_cast<uint64_t>(info->attached_proc_data.ppid)));

    json_object_object_add(jobj,
        "ProcessName",
        json_object_new_string(info->attached_proc_data.name));

    fprintf(fp, "%s\n", json_object_get_string(jobj));
    fclose(fp);

    json_object_put(jobj);
}

void win_fileextractor::update_file_metadata(drakvuf_trap_info_t* info,
    task_t& task)
{
    //update metadata: change size, add sha256
    auto file = get_metadata_filename(this->dump_folder, task.idx);
    if (file.empty())
        return;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "r+");
    if (!fp)
        return;
    fseek(fp, 0, SEEK_END);
    uint64_t size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    // NULL-terminate buffer to avoid "heap-buffer-overflow"
    auto buf = std::make_unique<char[]>(size+1);
    if (size != fread(buf.get(), sizeof(char), size, fp))
    {
        fclose(fp);
        return;
    }

    json_object* jobj = json_tokener_parse(buf.get());
    if (!jobj)
    {
        fclose(fp);
        return;
    }

    json_object_object_add(jobj,
        "FileSize",
        json_object_new_int64(task.file_size));

    json_object_object_add(jobj,
        "FileHash",
        json_object_new_string(task.file_sha256.data()));

    if (task.incomplete)
        json_object_object_add(jobj, "Incomplete", json_object_new_boolean(true));

    fseek(fp, 0, SEEK_SET);
    fprintf(fp, "%s\n", json_object_get_string(jobj));
    fclose(fp);

    json_object_put(jobj);
}

bool win_fileextractor::save_file_chunk(int file_sequence_number,
    const void* buffer,
    size_t size)
{
    auto file = get_data_filename(this->dump_folder, file_sequence_number);
    if (file.empty())
        return false;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "a");
    if (!fp) return false;

    bool success = (fwrite(buffer, size, 1, fp) == 1);
    fclose(fp);

    return success;
}

bool win_fileextractor::grow_copy(uint64_t old_size, uint64_t offset, uint64_t size)
{
    // Both are the guest's, any 64-bit number: compared so that the sum cannot wrap
    if (offset > MAX_FILE_BYTES || size > MAX_FILE_BYTES - offset)
        return false;

    const uint64_t hole = offset > old_size ? offset - old_size : 0;
    const uint64_t from = std::max(old_size, offset);
    const uint64_t data = offset + size > from ? offset + size - from : 0;
    if (hole > MAX_HOLE_BYTES - this->holes_total || data > MAX_TOTAL_BYTES - this->extracted_total)
        return false;

    this->holes_total += hole;
    this->extracted_total += data;
    return true;
}

bool win_fileextractor::save_file_chunk_rb(int file_sequence_number, uint64_t currentoffset,
    const void* buffer,
    size_t size)
{
    auto file = get_data_filename(this->dump_folder, file_sequence_number);
    if (file.empty())
        return false;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "rb+");
    if (!fp) return false;

    fseek(fp, 0, SEEK_END);
    const uint64_t file_size = ftell(fp);

    // check for special offset
    if (!((currentoffset & 0xffffffff) ^ FILE_WRITE_TO_END_OF_FILE))
        currentoffset = file_size;

    if (!grow_copy(file_size, currentoffset, size) || fseek(fp, currentoffset, SEEK_SET))
    {
        fclose(fp);
        return false;
    }

    bool success = (fwrite(buffer, size, 1, fp) == 1);
    fclose(fp);

    return (bool)success;
}

// Passes the pages of a write's buffer to sink with their file offsets. False when one could not be
// read: it is passed as zeros, so that the ones after it are where they belong. Each is a copy: the
// guest's other processors run on, and what a sink compares has to be what it stores.
bool win_fileextractor::read_mem_chunks(uint64_t cr3, addr_t str, uint64_t offset, size_t size,
    const std::function<void(uint64_t, const uint8_t*, size_t)>& sink)
{
    vmi_lock_guard vmi(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = cr3,
        .addr = str
    );
    addr_t currentbyteoffset = offset;
    addr_t aligned_size = size & ~(VMI_PS_4KB - 1);

    auto intra_page_offset = ctx.addr & (VMI_PS_4KB - 1);
    if (size & (VMI_PS_4KB - 1))
        aligned_size += VMI_PS_4KB;

    if (size + intra_page_offset > aligned_size)
        aligned_size += VMI_PS_4KB;


    auto num_pages = aligned_size / VMI_PS_4KB ;

    try
    {
        std::array<uint8_t, VMI_PS_4KB> page;
        std::vector<void*> access_ptrs(num_pages, nullptr);

        if (VMI_SUCCESS != vmi_mmap_guest(vmi, &ctx, num_pages, PROT_READ, access_ptrs.data()))
            std::fill(access_ptrs.begin(), access_ptrs.end(), nullptr);

        bool complete = true;
        for (size_t i = 0; i < num_pages; i++)
        {
            size_t write_size = size;

            if (write_size > VMI_PS_4KB - intra_page_offset)
                write_size = VMI_PS_4KB - intra_page_offset;

            if (access_ptrs[i])
                memcpy(page.data(), static_cast<const uint8_t*>(access_ptrs[i]) + intra_page_offset, write_size);
            else
                page.fill(0);
            sink(currentbyteoffset, page.data(), write_size);
            // check for special offset
            if (((currentbyteoffset & 0xffffffff) ^ FILE_WRITE_TO_END_OF_FILE))
                currentbyteoffset += write_size;

            if (access_ptrs[i])
                munmap(access_ptrs[i], VMI_PS_4KB);
            else
                complete = false;

            intra_page_offset = 0;
            size -= write_size;
        }
        return complete;
    }
    catch (const std::exception& ex)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] failed to read memory buffer: %s\n", ex.what());
        return false;
    }
}

// The task of the file that a handle is open on. A handle's number does not say which file: it is
// given to another one once it is closed, and a file can have several. So a task is known by the
// file object, whose memory is another file's in the end too, and then the name is not the same.
// Where there is none it is made for `reason`, unless that is `invalid`.
task_t* win_fileextractor::get_task(vmi_instance_t vmi, drakvuf_trap_info_t* info,
    handle_t handle, task_t::task_reason reason)
{
    addr_t file = 0;
    const auto filename = get_file_name(vmi, info, handle, &file, nullptr);
    if (!file)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] "
            "Skip on fail to get OBJECT_HEADER_BODY\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
        );
        return nullptr;
    }

    if (auto it = tasks.find(file); it != tasks.end())
    {
        task_t& task = *it->second;
        if (task.filename == filename || filename == UNKNOWN_NAME || task.filename == UNKNOWN_NAME)
        {
            // What is injected runs in this thread, whose process may have it under another number
            if (!task.injection_in_flight())
                task.handle = handle;
            return &task;
        }

        if (task.injection_in_flight())
        {
            if (reason != task_t::task_reason::invalid)
                print_extraction_failure(info, filename, "The file before it is still being read; the file is not extracted");
            return nullptr;
        }
        finish_open_task(task);
        remove_task(info, task, nullptr, false);
    }

    if (reason == task_t::task_reason::invalid)
        return nullptr;

    if (exclude.match(filename))
    {
        print_extraction_exclusion(info, filename);
        return nullptr;
    }

    return add_task(info, handle, filename, reason, file);
}

// Follows a file from now on. Nothing when there is no room for it, which is said.
task_t* win_fileextractor::add_task(drakvuf_trap_info_t* info, handle_t handle, const std::string& filename,
    task_t::task_reason reason, addr_t file_obj)
{
    auto task = std::make_unique<task_t>(handle, filename, reason, file_obj);
    // save some process info
    task->pid = info->attached_proc_data.pid;
    task->ppid = info->attached_proc_data.ppid;
    task->process_name = info->proc_data.name;
    task->number = this->next_task++;

    if (followed.full(task->name_bytes()))
        finish_oldest(info);
    if (followed.full(task->name_bytes()))
    {
        print_extraction_failure(info, filename, "Too many files are read at once; the file is not extracted");
        return nullptr;
    }

    followed.add(task->name_bytes());
    auto& added = tasks[file_obj];
    added = std::move(task);
    return added.get();
}

// A file that is still open, and is not followed to its close
void win_fileextractor::finish_open_task(task_t& task)
{
    if (task.changed_unseen)
    {
        print_task_failure(task, task.extracted ?
            "The file was changed after it was copied, and no close of it was seen; the copy is incomplete" :
            "The file was written to without NtWriteFile, and no close of it was seen; the file is not extracted");
        task.incomplete = true;
    }

    calc_checksum(task);
    update_file_metadata(nullptr, task);
    print_plugin_close_information(nullptr, task);
}

// Makes room for other files. One that is written to again is followed again, with a new copy;
// one that is only mapped is not read at its close.
void win_fileextractor::finish_oldest(drakvuf_trap_info_t* info)
{
    std::vector<task_t*> idle;
    for (auto& i: tasks)
        if (!i.second->injection_in_flight())
            idle.push_back(i.second.get());
    std::sort(idle.begin(), idle.end(), [](const task_t* a, const task_t* b)
    {
        return a->number < b->number;
    });

    size_t finished = 0;
    for (; finished < idle.size() && followed.crowded(); finished++)
    {
        finish_open_task(*idle[finished]);
        remove_task(info, *idle[finished], nullptr, false);
    }

    if (finished)
        print_extraction_failure(info, "", "Too many files are open for writing: the " + std::to_string(finished) +
            " that were opened first are taken as they are now");
}

// Windows closes what an ended process had open without a call of NtClose, and gives its number to
// another process
event_response_t win_fileextractor::delete_process_cb(drakvuf_t, drakvuf_trap_info_t* info)
{
    vmi_pid_t pid = 0;
    if (this->is_stopping() ||
        !drakvuf_get_process_pid(drakvuf, drakvuf_get_function_argument(drakvuf, info, 1), &pid))
        return VMI_EVENT_RESPONSE_NONE;

    createfile_ret_hooks.forget_process(pid);
    writefile_ret_hooks.forget_process(pid);
    eof_ret_hooks.forget_process(pid);

    for (auto it = tasks.begin(); it != tasks.end();)
    {
        task_t& task = *(it++)->second;
        const bool in_its_thread = task.injection_in_flight() && task.target.ret_pid == pid;
        if (task.pid != static_cast<uint64_t>(pid) && !in_its_thread)
            continue;

        // Its thread is gone, and with it the call it was in
        if (task.injection_in_flight())
        {
            mark_incomplete(info, task, "The process ended while the file was read; the copy is incomplete");
            pools.give_back(task.pool);
            apply_deferred_writes(info, task);
        }
        finish_open_task(task);
        remove_task(info, task, nullptr, false);
    }
    return VMI_EVENT_RESPONSE_NONE;
}

void win_fileextractor::free_resources(drakvuf_trap_info_t* info, task_t& task)
{
    PRINT_DEBUG(
        "[FILEEXTRACTOR] Free task: "
        "pid %d, name '''%s''', stage %d\n"
        , task.target.ret_pid, task.filename.data()
        , (int)task.stage());
    // Any other event is another call, possibly of another thread, and the saved
    // registers are an earlier one's
    if (task.on_return)
        drakvuf_vmi_response_set_gpr_registers(drakvuf, info, &task.target.regs, true);
    pools.give_back(task.pool);
}

void win_fileextractor::remove_task(drakvuf_trap_info_t* info, task_t& task,
    const char* fail_msg, bool restore_registers)
{
    if (fail_msg)
        print_extraction_failure(info, task.filename, fail_msg);

    PRINT_DEBUG(
        "[FILEEXTRACTOR] Remove task: "
        "pid %lu, handle %#lx, name '''%s''', stage %d\n"
        , task.pid, task.handle, task.filename.data()
        , (int)task.stage());

    if (restore_registers)
        free_resources(info, task);

    task.forget_deferred(this->deferred_total);
    followed.remove(task.name_bytes());
    tasks.erase(task.file_obj);
}

void win_fileextractor::read_vm(vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    auto size = task.bytes_to_read;
    if (!size)
        return;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = task.pool
    );

    auto num_pages = size / VMI_PS_4KB;
    if (num_pages * VMI_PS_4KB < size)
        ++num_pages;
    static const uint8_t zeros[VMI_PS_4KB] = {};
    std::vector<void*> access_ptrs(num_pages, nullptr);
    if (VMI_SUCCESS != vmi_mmap_guest(vmi, &ctx, num_pages, PROT_READ, access_ptrs.data()))
        std::fill(access_ptrs.begin(), access_ptrs.end(), nullptr);

    uint64_t bytes_read = 0;
    bool complete = true;
    for (size_t i = 0; i < num_pages; ++i)
    {
        const uint64_t bytes_to_read = std::min((uint64_t)VMI_PS_4KB, size - bytes_read);
        bytes_read += bytes_to_read;
        complete = save_file_chunk(task.idx, access_ptrs[i] ?: zeros, bytes_to_read) && access_ptrs[i] && complete;
        if (access_ptrs[i])
            munmap(access_ptrs[i], VMI_PS_4KB);
    }
    if (!complete)
        mark_incomplete(info, task, "A part of the file could not be read or stored; the copy is incomplete");
}

bool win_fileextractor::is_handle_valid(handle_t handle)
{
    return handle && !VMI_GET_BIT(handle, 31);
}

// The task whose injected call returns to this hook. Only a task with a call in
// flight waits for one: an idle task keeps the context of its last injection,
// which a later call of the same thread would match.
task_t* win_fileextractor::find_returning_task(drakvuf_trap_info_t* info)
{
    for (auto& i: tasks)
        if (i.second->injection_in_flight() &&
            drakvuf_check_return_context(drakvuf,
                info,
                i.second->target.ret_pid,
                i.second->target.ret_tid,
                i.second->target.ret_rsp))
            return i.second.get();

    return nullptr;
}

// A task found by its handle while its injected call is in flight on its thread,
// e.g. another thread of the process writes to the same handle. Only the return
// of that call may advance the task: dispatch_task() takes this call's registers
// for its result and restores or reuses the registers saved on the task's thread,
// moving this thread onto that thread's stack. The caller defers or skips the call.
bool win_fileextractor::is_task_busy(drakvuf_trap_info_t* info, task_t* task, const char* action)
{
    if (!task->injection_in_flight())
        return false;

    PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] [%d:%u] "
        "%s on injection in flight\n"
        , info->event_uid
        , info->attached_proc_data.pid, info->attached_proc_data.tid
        , task->target.ret_pid, task->target.ret_tid
        , action
    );
    return true;
}

task_t* win_fileextractor::close_cb_get_task(drakvuf_trap_info_t* info)
{
    task_t* task = find_returning_task(info);

    if (!task && !is_stopping())
    {
        auto handle = drakvuf_get_function_argument(drakvuf, info, 1);
        if (tasks.empty() || !is_handle_valid(handle))
            return nullptr;

        /* The system closes handle to untracked resource. So do nothing. */
        const addr_t file = get_file_object(info, handle);
        if (tasks.find(file) == tasks.end())
            return nullptr;

        /* If there are more then one open handle to the file. So do nothing. */
        uint64_t handle_count = 1;
        if (get_file_object_handle_count(info, file, &handle_count) &&
            handle_count > 1)
            return nullptr;

        vmi_lock_guard vmi(drakvuf);
        task = get_task(vmi, info, handle, task_t::task_reason::invalid);
        if (!task)
            return nullptr;
        if (is_task_busy(info, task, "Defer close"))
        {
            task->close_deferred = true;
            return nullptr;
        }
    }

    return task;
}

void win_fileextractor::close_cb_handle_unextracted(drakvuf_trap_info_t* info,
    task_t* task)
{
    vmi_lock_guard vmi(drakvuf);

    // extract file and close task
    //
    // Historically all 'write' reason tasks were skipped at close on the
    // assumption that writefile_cb had already attempted extraction. In
    // practice that misses real cases:
    //
    //   1. The write-time extraction was abandoned mid-state-machine
    //      because subsequent NtWriteFile events on the same handle never
    //      fired before close (single-shot writes by services like the
    //      Event Log writing to *.evtx files).
    //   2. The first write went through the cache manager / memory-mapped
    //      I/O path and never triggered our hook, so the writer-time
    //      extraction never even started even though FILE_OBJECT->Flags
    //      records the modification.
    //
    // Use FO_FILE_MODIFIED as the gating signal: the kernel sets it
    // whenever the file's data has been changed since open. If the flag is
    // set and we never produced an extracted copy, retry the extraction
    // from a clean 'pending' state at close time. The writer's handle is
    // still valid for one more injected call chain because we are
    // intercepting NtClose entry, not return.
    //
    // The return of a call that was injected here comes to this function too:
    // it goes on with the extraction and must not start it anew.
    // A change that no hook has the data of may not have set the flag: a write through a view does not.
    if (task->changed_unseen && !task->injection_in_flight())
    {
        task->stage(task_t::stage_t::pending);
        if (task->mapped && is_still_mapped(vmi, info, *task))
            mark_incomplete(info, *task, "The file is still mapped for writing at its last close; the copy is incomplete");
    }
    else if (task->reason == task_t::task_reason::write && !task->injection_in_flight())
    {
        uint64_t current_flags = task->fo_flags;
        if (!current_flags)
            get_file_object_flags(info, vmi, task->handle, &current_flags);

        if (!(current_flags & FO_FILE_MODIFIED))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] [%d:%d]"
                "Skip 'write' task on close handle (FO_FILE_MODIFIED not set)\n"
                , info->event_uid
                , info->attached_proc_data.pid, info->attached_proc_data.tid
                , task->target.ret_pid, (int)task->stage()
            );
            remove_task(info, *task, nullptr, false);
            return;
        }

        task->fo_flags = current_flags;
        task->stage(task_t::stage_t::pending);
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] [%d:%d]"
            "Retry 'write' task on close handle (FO_FILE_MODIFIED set)\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
            , task->target.ret_pid, (int)task->stage()
        );
    }

    check_stack_marker(info, vmi, task);

    auto status = dispatch_task(vmi, info, *task);

    // Said already, and there is no copy a record could be of
    if (error::error == status || error::none == status)
    {
        remove_task(info, *task);
        return;
    }

    if (error::zero_size == status)
    {
        // create new file for later updates
        // save metadata
        if (!task->idx)
            task->idx = ++this->sequence_number;

        auto file = get_data_filename(this->dump_folder, task->idx);
        if (file.empty())
        {
            remove_task(info, *task, "Failed to get file name");
            return;
        }

        umask(S_IWGRP|S_IWOTH);
        FILE* fp = fopen(file.data(), "w");
        if (!fp)
        {
            remove_task(info, *task, "Failed to open backing file");
            return;
        }

        fclose(fp);
        save_file_metadata(info, 0, *task);

        task->stage(task_t::stage_t::finished);
        status = error::success;
    }

    if (task_t::stage_t::finished == task->stage())
    {
        apply_deferred_writes(info, *task);
        calc_checksum(*task);
        update_file_metadata(info, *task);
        print_file_information(info, *task);
        remove_task(info, *task);
    }
}

void win_fileextractor::close_cb_handle_extracted(drakvuf_trap_info_t* info,
    task_t* task)
{
    // The copy is what the file was, and what was written to it since: the file is copied once more as
    // it is now. Both are kept, since what is gone from the file may be what mattered.
    if (task->changed_unseen)
    {
        calc_checksum(*task);
        update_file_metadata(nullptr, *task);
        print_file_information(info, *task);
        task->start_over();
        close_cb_handle_unextracted(info, task);
        return;
    }

    task->closed = true;
    calc_checksum(*task);
    update_file_metadata(nullptr, *task);
    print_file_information(info, *task);
    // No need to restore registsers because not in return from injection
    remove_task(info, *task, nullptr, false);
}

task_t* win_fileextractor::get_task_for_delete(vmi_instance_t vmi,
    drakvuf_trap_info_t* info, handle_t handle, addr_t fileinfo,
    uint32_t fileinfoclass)
{
    if (!is_handle_valid(handle))
        return nullptr;

    // A flag that is not in memory yet, in a view that nothing has touched, may ask for it
    bool delete_requested = false;
    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.dtb = info->regs->cr3;
    ctx.addr = fileinfo;

    switch (fileinfoclass)
    {
        case FILE_DISPOSITION_INFORMATION:
        {
            uint8_t delete_file = 0;
            delete_requested = VMI_SUCCESS != vmi_read_8(vmi, &ctx, &delete_file) ||
                delete_file;
            break;
        }
        case FILE_DISPOSITION_INFORMATION_EX:
        {
            uint32_t flags = 0;
            delete_requested = VMI_SUCCESS != vmi_read_32(vmi, &ctx, &flags) ||
                (flags & FILE_DISPOSITION_DELETE);
            break;
        }
        default:
            return nullptr;
    }

    if (!delete_requested)
        return nullptr;

    return get_task(vmi, info, handle, task_t::task_reason::del);
}

task_t* win_fileextractor::get_task_for_eof(vmi_instance_t vmi,
    drakvuf_trap_info_t* info, handle_t handle, addr_t fileinfo)
{
    if (!is_handle_valid(handle))
        return nullptr;

    uint64_t eof = 0;
    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.dtb = info->regs->cr3;
    ctx.addr = fileinfo;

    const bool read = VMI_SUCCESS == vmi_read_64(vmi, &ctx, &eof);
    task_t* task = get_task(vmi, info, handle, task_t::task_reason::write);
    if (!task)
        return nullptr;

    if (!read)
    {
        task->changed_unseen = true;
        return nullptr;
    }

    if (task->extracted || is_task_busy(info, task, "Skip NtSetInformationFile"))
    {
        hook_eof_return(info, *task, eof, false);
        return nullptr;
    }

    task->new_eof = eof;
    return task;
}

// The end of a file that has a copy already, or is being copied. It is not the kernel's yet.
void win_fileextractor::hook_eof_return(drakvuf_trap_info_t* info, task_t& task, uint64_t eof, bool allocation)
{
    auto hook = createReturnHook<eof_result_t>(info, &win_fileextractor::eof_ret_cb);
    if (!hook)
        return;
    auto params = libhook::GetTrapParams<eof_result_t>(hook->trap_);
    params->file_obj = task.file_obj;
    params->task_number = task.number;
    params->eof = eof;
    params->allocation = allocation;

    follow_to_return(info, eof_ret_hooks, std::move(hook));
}

event_response_t win_fileextractor::eof_ret_cb(drakvuf_t, drakvuf_trap_info_t* info)
{
    auto params_copy = *libhook::GetTrapParams<eof_result_t>(info);
    eof_ret_hooks.erase(make_hook_id(info, params_copy.target_rsp));

    auto it = tasks.find(params_copy.file_obj);
    if (FAILED(info->regs->rax) || it == tasks.end() || it->second->number != params_copy.task_number)
        return VMI_EVENT_RESPONSE_NONE;

    task_t& task = *it->second;
    // Whether the copy that is being made has the old end or the new one is not known
    if (task.injection_in_flight())
    {
        task.changed_unseen = true;
        return VMI_EVENT_RESPONSE_NONE;
    }

    const auto file = get_data_filename(this->dump_folder, task.idx);
    struct stat copy = {};
    if (!task.extracted || stat(file.data(), &copy))
        return VMI_EVENT_RESPONSE_NONE;

    const uint64_t size = copy.st_size;
    // Cut off in the guest. The copy keeps it, and a second one is made at the close.
    if (params_copy.eof < size)
        task.changed_unseen = true;
    else if (params_copy.eof > size && !params_copy.allocation)
    {
        if (!grow_copy(size, params_copy.eof, 0))
            mark_incomplete(info, task, EOF_LOST);
        else if (truncate(file.data(), params_copy.eof))
            mark_incomplete(info, task, WRITE_LOST);
    }
    return VMI_EVENT_RESPONSE_NONE;
}

task_t* win_fileextractor::setinformation_cb_get_task(drakvuf_trap_info_t* info)
{
    vmi_lock_guard vmi(drakvuf);

    // checking the call context
    // if returned from the injected call, then we continue extracting file
    // else we make a new task, or update extracted file
    task_t* task = find_returning_task(info);

    if (task)
        return task->extracted ? nullptr : task;

    // Don't start new work on plugin begin stop
    if (this->is_stopping())
    {
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] Skip on plugin stop\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
        );
        return nullptr;
    }

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t fileinfo = drakvuf_get_function_argument(drakvuf, info, 3);
    uint32_t fileinfoclass = drakvuf_get_function_argument(drakvuf, info, 5);

    switch (fileinfoclass)
    {
        case FILE_DISPOSITION_INFORMATION:
        case FILE_DISPOSITION_INFORMATION_EX:
            task = get_task_for_delete(vmi, info, handle, fileinfo, fileinfoclass);
            break;

        case FILE_END_OF_FILE_INFORMATION:
            task = get_task_for_eof(vmi, info, handle, fileinfo);
            break;

        // Less than the file has cuts it off, more says nothing about its end
        case FILE_ALLOCATION_INFORMATION:
            if (is_handle_valid(handle) && tasks.count(get_file_object(info, handle)))
                task = get_task(vmi, info, handle, task_t::task_reason::invalid);
            if (task)
            {
                uint64_t allocation = 0;
                if (get_write_offset(vmi, info, fileinfo, &allocation))
                    hook_eof_return(info, *task, allocation, true);
                else
                    task->changed_unseen = true;
            }
            return nullptr;
    }

    if (task && task->extracted)
        return nullptr;

    // As for an extracted task, the end of file and delete requests do not change
    // an extraction once it runs
    if (task && is_task_busy(info, task, "Skip NtSetInformationFile"))
        return nullptr;

    return task;
}

task_t* win_fileextractor::writefile_cb_get_task(drakvuf_trap_info_t* info)
{
    vmi_lock_guard vmi(drakvuf);

    // checking the call context
    // if returned from the injected call, then we continue extracting file
    // else we make a new task, or update extracted file
    task_t* task = find_returning_task(info);

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);

    if (!task && is_handle_valid(handle))
    {
        if (this->is_stopping())
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] Skip on plugin stop\n"
                , info->event_uid
                , info->attached_proc_data.pid, info->attached_proc_data.tid
            );
            return nullptr;
        }

        // The first NtWriteFile call makes the task, the following ones find it
        task = get_task(vmi, info, handle, task_t::task_reason::write);
        if (!task)
            return nullptr;
        if (is_task_busy(info, task, "Defer NtWriteFile"))
        {
            defer_write(vmi, info, *task);
            return nullptr;
        }
    }

    return task;
}
/*****************************************************************************
 *                             Public interface                              *
 *****************************************************************************/
win_fileextractor::win_fileextractor(drakvuf_t drakvuf,
    const fileextractor_config* c,
    output_format_t output)
    : pluginex(drakvuf, output)
    , timeout{c->timeout}
    , is32bit(drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E)
    , dump_folder(c->dump_folder)
    , hash_size(c->hash_size)
    , extract_size(c->extract_size)
    , exclude{c->exclude_file, "[FILEEXTRACTOR]"}
    , format(output)
    , sequence_number()
{
    if (dump_folder == nullptr)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] No dump folder specified\n");
        return;
    }

    if ( !drakvuf_get_kernel_struct_members_array_rva(drakvuf,
            offset_names, this->offsets.size(), this->offsets.data()) )
        throw -1;

    if ( !drakvuf_get_kernel_struct_size(drakvuf,
            "_CONTROL_AREA", &this->control_area_size) )
        throw -1;

    if ( VMI_PM_LEGACY == drakvuf_get_page_mode(drakvuf) )
        this->mmpte_size = 4;
    else
        this->mmpte_size = 8;

    // Not needed to copy a file
    if ( !drakvuf_get_kernel_struct_member_rva(drakvuf, "_CONTROL_AREA", "NumberOfUserReferences", &this->user_references) )
        this->user_references = 0;

    if (this->hash_size)
        this->hash_size = this->hash_size*1024*1024;
    if (this->extract_size)
        this->extract_size = this->extract_size*1024*1024;

    this->queryvolumeinfo_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwQueryVolumeInformationFile");
    this->queryinfo_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwQueryInformationFile");
    this->createsection_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwCreateSection");
    this->close_handle_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwClose");
    this->mapview_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwMapViewOfSection");
    this->unmapview_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwUnmapViewOfSection");
    this->readfile_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwReadFile");
    this->waitobject_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwWaitForSingleObject");
    this->exallocatepool_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ExAllocatePoolWithTag");
    this->exfreepool_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ExFreePoolWithTag");
    this->memcpy_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "RtlCopyMemoryNonTemporal");

    if (!this->queryvolumeinfo_va ||
        !this->queryinfo_va ||
        !this->createsection_va ||
        !this->close_handle_va ||
        !this->mapview_va ||
        !this->unmapview_va ||
        !this->readfile_va ||
        !this->waitobject_va ||
        !this->exallocatepool_va ||
        !this->exfreepool_va ||
        !this->memcpy_va)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] Failed to get function address\n");
        throw -1;
    }

    this->setinformation_hook = createSyscallHook("NtSetInformationFile", &win_fileextractor::setinformation_cb);
    this->writefile_hook = createSyscallHook("NtWriteFile", &win_fileextractor::writefile_cb);
    this->close_hook = createSyscallHook("NtClose", &win_fileextractor::close_cb);
    this->createsection_hook = createSyscallHook("NtCreateSection", &win_fileextractor::createsection_cb);
    // Not in every version of Windows
    this->createsectionex_hook = createSyscallHook("NtCreateSectionEx", &win_fileextractor::createsection_cb);
    this->copyfilechunk_hook = createSyscallHook("NtCopyFileChunk", &win_fileextractor::copyfilechunk_cb);
    this->writefilegather_hook = createSyscallHook("NtWriteFileGather", &win_fileextractor::writefilegather_cb);
    this->createfile_hook = createSyscallHook("NtCreateFile", &win_fileextractor::createfile_cb);
    this->openfile_hook = createSyscallHook("NtOpenFile", &win_fileextractor::openfile_cb);
    this->delete_process_hook = createSyscallHook("PspProcessDelete", &win_fileextractor::delete_process_cb);
}

/* NOTE One should run drakvuf loop to restore VM state.
 *
 * The plug-in injects syscalls thus changes the state. So to avoid BSOD
 * one should restore state here. This requires to allow VM to live for a
 * while.
 *
 * Hint: there is no need to wait all files read finish. Just waite every
 * hook and restore state.
 */

bool win_fileextractor::stop_impl()
{
    if (!begin_stop_at)
        begin_stop_at = g_get_real_time() / G_USEC_PER_SEC;

    for (auto& i: tasks)
        if (i.second->stage() != task_t::stage_t::pending && i.second->stage() != task_t::stage_t::finished)
        {
            PRINT_DEBUG(
                "[FILEEXTRACTOR] Pending tasks count: %zu. "
                "pid %d, name '''%s''', stage %d\n"
                , tasks.size()
                , i.second->target.ret_pid, i.second->filename.data()
                , (int)i.second->stage());
            return false;
        }

    //hash calculation and metadata update for still opened tasks
    for (auto& i: tasks)
        finish_open_task(*i.second);

    return true;
}
