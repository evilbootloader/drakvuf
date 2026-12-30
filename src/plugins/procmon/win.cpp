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

#include <inttypes.h>
#include <assert.h>

#include <libdrakvuf/ntstatus.h>

#include "../plugins.h"
#include "plugins/output_format.h"
#include "win.h"
#include "winnt.h"
#include "privileges.h"

using namespace procmon_ns;

namespace
{

// The CLIENT_ID a process or a thread is opened by. A member is nothing where it could not be read
struct client_id_t
{
    addr_t addr = 0;
    std::optional<uint32_t> process;
    std::optional<uint32_t> thread;
};

struct open_process_result_t: public call_result_t
{
    open_process_result_t() : call_result_t(), process_handle_addr(), desired_access(), object_attributes_addr() {}

    addr_t process_handle_addr;
    uint32_t desired_access;
    addr_t object_attributes_addr;
    client_id_t client;
};

struct open_thread_result_t: public call_result_t
{
    open_thread_result_t() : call_result_t(), thread_handle_addr(), desired_access(), object_attributes_addr() {}

    addr_t thread_handle_addr;
    uint32_t desired_access;
    addr_t object_attributes_addr;
    client_id_t client;
};

struct process_creation_result_t: public call_result_t
{
    process_creation_result_t() : call_result_t(), new_process_handle_addr(), new_thread_handle_addr(), user_process_parameters_addr() {}

    addr_t new_process_handle_addr;
    addr_t new_thread_handle_addr;
    addr_t user_process_parameters_addr;
};

struct process_create_ex_result_t: public call_result_t
{
    process_create_ex_result_t() : call_result_t(), process_handle_addr(), desired_access(), object_attributes_addr(), parent_process(), flags(), section_handle(), debug_port(), exception_port(), job_member_level() {}

    addr_t process_handle_addr;
    uint32_t desired_access;
    addr_t object_attributes_addr;
    uint64_t parent_process;
    uint32_t flags;
    uint64_t section_handle;
    uint64_t debug_port;
    uint64_t exception_port;
    uint32_t job_member_level;
};

struct process_visitor_ctx
{
    output_format_t format;
};

} // namespace

/*
 * A UNICODE_STRING of a process, which that process or its creator filled in. GetCommandLineW gives a
 * program the characters up to the NUL whatever Length says, so whoever goes by Length can be shown less:
 * read to the NUL here. MaximumLength is not looked at, and an unpaired surrogate is replaced, as
 * vmi_read_unicode_str does.
 */
static std::optional<std::string> read_text(drakvuf_t drakvuf, access_context_t ctx, addr_t string, size_t pointer_size)
{
    vmi_reader_guard vmi(drakvuf);
    uint16_t length = 0;
    addr_t buffer = 0;

    ctx.addr = string;
    if (VMI_SUCCESS != vmi_read_16(vmi, &ctx, &length))
        return {};

    ctx.addr = string + pointer_size;
    if (VMI_SUCCESS != vmi_read(vmi, &ctx, pointer_size, &buffer, nullptr))
        return {};

    if (!buffer)
        return length ? std::nullopt : std::make_optional<std::string>();

    ctx.addr = buffer;
    // Counts the NUL. 0 where a page before it cannot be read, and then the text goes on for longer than is known
    const size_t to_nul = drakvuf_wchar_string_length(drakvuf, &ctx);
    if (!to_nul)
        return {};

    const size_t count = to_nul - 1;
    std::vector<gunichar2> text(count + 1);
    if (count && VMI_SUCCESS != vmi_read(vmi, &ctx, count * sizeof(gunichar2), text.data(), nullptr))
        return {};

    for (size_t i = 0; i < count; ++i)
    {
        const bool high = text[i] >= 0xD800 && text[i] < 0xDC00;
        if (high && text[i + 1] >= 0xDC00 && text[i + 1] < 0xE000)
            ++i;
        else if (text[i] >= 0xD800 && text[i] < 0xE000)
            text[i] = 0xFFFD;
    }

    gchar* utf8 = g_utf16_to_utf8(text.data(), count, nullptr, nullptr, nullptr);
    if (!utf8)
        return {};
    std::string result(utf8);
    g_free(utf8);

    if (to_nul >= VMI_READ_STR_MAX / 2)
        result += " [cut by DRAKVUF]";
    return result;
}

/*
 * What the process has in its own memory. The kernel puts it there while it creates the process, from
 * the creator's parameters as it captured them. Until the process runs its creator can write there, and
 * from then on the process can: the creator's memory, which it changes as it likes, is not read.
 */
static process_parameters read_own_parameters(win_procmon* f, drakvuf_t drakvuf, addr_t process)
{
    process_parameters own;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB
    );
    if (!drakvuf_get_process_dtb(drakvuf, process, &ctx.dtb))
        return own;

    vmi_reader_guard vmi(drakvuf);
    // The page tables may lie where those of an earlier process did
    vmi_v2pcache_flush(vmi, ctx.dtb);

    // A 32-bit program of an x64 Windows reads a copy of its own. Where the kernel does not make it
    // with the first, the process does as it starts: it is not there yet, and the first is what it will be.
    if (f->peb32_process_parameters)
    {
        const addr_t peb32 = drakvuf_get_wow_peb(drakvuf, &ctx, process);
        if (peb32)
        {
            // Of the 32-bit _RTL_USER_PROCESS_PARAMETERS, which the kernel's symbols do not have
            constexpr addr_t IMAGE_PATH_NAME32 = 0x38, COMMAND_LINE32 = 0x40;
            uint32_t parameters32 = 0;

            ctx.addr = peb32 + f->peb32_process_parameters;
            if (VMI_SUCCESS != vmi_read_32(vmi, &ctx, &parameters32))
                return own;
            if (parameters32)
            {
                own.image_path = read_text(drakvuf, ctx, parameters32 + IMAGE_PATH_NAME32, sizeof(uint32_t));
                own.command_line = read_text(drakvuf, ctx, parameters32 + COMMAND_LINE32, sizeof(uint32_t));
                return own;
            }
        }
    }

    addr_t peb = 0;
    ctx.addr = process + f->offsets[PROCESS_PEB];
    if (VMI_SUCCESS != vmi_read_addr(vmi, &ctx, &peb) || !peb)
        return own;

    addr_t parameters = 0;
    ctx.addr = peb + f->offsets[PEB_PROCESS_PARAMETERS];
    if (VMI_SUCCESS != vmi_read_addr(vmi, &ctx, &parameters) || !parameters)
        return own;

    const size_t pointer_size = drakvuf_get_address_width(drakvuf);
    own.image_path = read_text(drakvuf, ctx, parameters + f->offsets[USER_PROCESS_PARAMS_IMAGEPATHNAME], pointer_size);
    own.command_line = read_text(drakvuf, ctx, parameters + f->offsets[USER_PROCESS_PARAMS_COMMANDLINE], pointer_size);
    return own;
}

// null in the record where it could not be read, which "" is not
static std::optional<fmt::Qstr<const char*>> printable(const std::optional<std::string>& text)
{
    if (!text)
        return {};
    return fmt::Qstr<const char*>(text->c_str());
}

// The same, as the CommandLine of a creation is printed
static std::optional<fmt::Qstr<const char*>> printable_escaped(const std::optional<std::string>& text)
{
    if (!text)
        return {};
    gchar* escaped = g_strescape(text->c_str(), nullptr);
    fmt::Qstr<const char*> result(escaped);
    g_free(escaped);
    return result;
}

/*
 * "ProcessStart": a record of the new process, not of a call. It is printed when a thread of it is let
 * run, or once its creation is printed, whichever is later, and again if only a later try could read it.
 *
 * A creator that keeps the main thread suspended can let another one run first, with parameters that are
 * only for show, and put the real ones there after. So until the main thread runs, every record is
 * followed by another where the command line is a different one by then: the last is the program's.
 */
static void print_process_start(win_procmon* f, drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid)
{
    auto it = f->starting.find(pid);
    if (it == f->starting.end())
        return;

    const auto& child = it->second;
    proc_data_t proc_data{};
    if (!drakvuf_get_process_data(drakvuf, child.process, &proc_data))
        return; // retry_process_start tries again

    fmt::print(f->m_output_format, "procmon", drakvuf, nullptr,
        keyval("TimeStamp", TimeVal{UNPACK_TIMEVAL(info->timestamp)}),
        keyval("PID", fmt::Nval(pid)),
        keyval("PPID", fmt::Nval(proc_data.ppid)),
        keyval("TID", fmt::Nval(child.tid)),
        keyval("UserId", fmt::Nval(proc_data.userid)),
        keyval("ProcessName", fmt::Estr(proc_data.name)),
        keyval("Method", fmt::Qstr("ProcessStart")),
        keyval("EventUID", fmt::Xval(info->event_uid)),
        keyval("ImagePathName", printable(child.own.image_path)),
        keyval("CommandLine", printable_escaped(child.own.command_line))
    );
    g_free(const_cast<char*>(proc_data.name));

    if (child.own.command_line && child.main_runs)
        f->starting.erase(it);
}

/*
 * At the process's own calls, while its command line is not known: a page of it was not there when it
 * began to run, or that moment was missed.
 */
static void retry_process_start(win_procmon* f, drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto it = f->starting.find(info->proc_data.pid);
    if (it == f->starting.end() || !it->second.announced)
        return;

    auto& child = it->second;
    // Told already, and the main thread is still to run
    if (child.tid && child.own.command_line)
        return;
    child.own = read_own_parameters(f, drakvuf, child.process);
    // That it cannot be read is said once
    if (!child.own.command_line && child.tid)
        return;

    // No thread was seen to begin, so the main one's was missed as well
    if (!child.tid)
        child.main_runs = true;
    child.tid = info->proc_data.tid;
    print_process_start(f, drakvuf, info, info->proc_data.pid);
}

static event_response_t insert_thread_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    // PETHREAD Thread, PEPROCESS Process
    addr_t process = drakvuf_get_function_argument(drakvuf, info, 2);
    if (!drakvuf_is_process(drakvuf, info->regs->cr3, process))
        return VMI_EVENT_RESPONSE_NONE;

    uint32_t threads = 0;
    {
        vmi_reader_guard vmi(drakvuf);
        if (VMI_SUCCESS != vmi_read_32_va(vmi, process + plugin->offsets[PROCESS_ACTIVE_THREADS], 0, &threads))
            return VMI_EVENT_RESPONSE_NONE;
    }

    // The first thread of a process, which has its parameters by now and cannot have run
    vmi_pid_t pid = 0;
    if (threads || !drakvuf_get_process_pid(drakvuf, process, &pid) || !pid)
        return VMI_EVENT_RESPONSE_NONE;

    starting_process child;
    child.process = process;
    child.main_thread = drakvuf_get_function_argument(drakvuf, info, 1);

    auto creation = plugin->creating.find(info->proc_data.tid);
    if (creation != plugin->creating.end())
        creation->second = { pid, read_own_parameters(plugin, drakvuf, process) };
    else
        // NtCreateProcessEx has returned and is printed; this is its creator's NtCreateThreadEx
        child.announced = true;

    plugin->starting[pid] = child;
    return VMI_EVENT_RESPONSE_NONE;
}

/*
 * A new thread comes here once it is let run, for a process created suspended when it is resumed, and
 * before it has executed anything in user mode. What the creator wrote into the process meanwhile is
 * what the program will read.
 */
static event_response_t begin_thread_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<win_procmon>(info);

    auto it = plugin->starting.find(info->proc_data.pid);
    if (it == plugin->starting.end() || it->second.main_runs)
        return VMI_EVENT_RESPONSE_NONE;

    auto& child = it->second;
    child.main_runs = drakvuf_get_current_thread(drakvuf, info) == child.main_thread;
    auto own = read_own_parameters(plugin, drakvuf, child.process);
    if (child.tid && own.command_line == child.own.command_line)
    {
        // As the last record has it, or will have it
        if (child.main_runs && child.announced && own.command_line)
            plugin->starting.erase(it);
        return VMI_EVENT_RESPONSE_NONE;
    }
    child.tid = info->proc_data.tid;
    child.own = std::move(own);
    // Else NtCreateUserProcess has not returned yet, and process_creation_return_hook prints it
    if (child.announced)
        print_process_start(plugin, drakvuf, info, info->proc_data.pid);
    return VMI_EVENT_RESPONSE_NONE;
}

static void print_process_creation_result(
    win_procmon* f, drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    reg_t status, addr_t new_process_handle, vmi_pid_t new_pid,
    addr_t new_thread_handle, uint32_t new_tid,
    addr_t user_process_parameters_addr, const created_process& child)
{
    addr_t cmdline_addr = user_process_parameters_addr + f->offsets[USER_PROCESS_PARAMS_COMMANDLINE];
    addr_t imagepath_addr = user_process_parameters_addr + f->offsets[USER_PROCESS_PARAMS_IMAGEPATHNAME];
    addr_t dllpath_addr = user_process_parameters_addr + f->offsets[USER_PROCESS_PARAMS_DLLPATH];
    addr_t curdir_handle_addr = user_process_parameters_addr + f->offsets[USER_PROCESS_PARAMS_CURRENTDIRECTORY] + f->offsets[CURDIR_HANDLE];
    addr_t curdir_dospath_addr = user_process_parameters_addr + f->offsets[USER_PROCESS_PARAMS_CURRENTDIRECTORY] + f->offsets[CURDIR_DOSPATH];

    unicode_string_t* cmdline_us = drakvuf_read_unicode(drakvuf, info, cmdline_addr);
    unicode_string_t* imagepath_us = drakvuf_read_unicode(drakvuf, info, imagepath_addr);
    unicode_string_t* dllpath_us = drakvuf_read_unicode(drakvuf, info, dllpath_addr);

    char* curdir = nullptr;
    {
        auto vmi = vmi_lock_guard(drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = curdir_handle_addr
        );
        addr_t curdir_handle = 0;

        if (VMI_SUCCESS == vmi_read_addr(vmi, &ctx, &curdir_handle))
            curdir = drakvuf_get_filename_from_handle(drakvuf, info, curdir_handle);
    }

    if (!curdir)
    {
        unicode_string_t* curdir_us = drakvuf_read_unicode(drakvuf, info, curdir_dospath_addr);
        if (curdir_us)
        {
            curdir = (char*)curdir_us->contents;
            curdir_us->contents = nullptr;
            vmi_free_unicode_str(curdir_us);
        }
        else
            curdir = g_strdup("");
    }

    gchar* cmdline = g_strescape(cmdline_us ? reinterpret_cast<char const*>(cmdline_us->contents) : "", NULL);
    char const* imagepath = imagepath_us ? reinterpret_cast<char const*>(imagepath_us->contents) : "";
    char const* dllpath = dllpath_us ? reinterpret_cast<char const*>(dllpath_us->contents) : "";

    addr_t process, dtb;
    proc_data_t proc_data{};
    if (drakvuf_get_process_by_pid(drakvuf, new_pid, &process, &dtb))
    {
        drakvuf_get_process_data(drakvuf, process, &proc_data);
    }

    // NewPid and the creator's strings are from its memory after the call, where it can have put anything:
    // the handles, or the strings, of something else. Child* is what the kernel made.
    std::optional<fmt::Nval<vmi_pid_t>> child_pid;
    if (child.pid)
        child_pid = fmt::Nval(child.pid);

    fmt::print(f->m_output_format, "procmon", drakvuf, info,
        keyval("Status", fmt::Xval(status)),
        keyval("NewProcessHandle", fmt::Xval(new_process_handle)),
        keyval("NewPid", fmt::Nval(new_pid)),
        keyval("NewThreadHandle", fmt::Xval(new_thread_handle)),
        keyval("NewTid", fmt::Nval(new_tid)),
        keyval("CommandLine", fmt::Qstr(cmdline)),
        keyval("ImagePathName", fmt::Qstr(imagepath)),
        keyval("DllPath", fmt::Qstr(dllpath)),
        keyval("CWD", fmt::Qstr(curdir)),
        keyval("Bitness", fmt::Nval(static_cast<int>(proc_data.bitness))),
        keyval("ChildPid", child_pid),
        keyval("ChildImagePathName", printable(child.own.image_path)),
        keyval("ChildCommandLine", printable_escaped(child.own.command_line))
    );

    g_free(cmdline);
    g_free(curdir);
    if (cmdline_us)
        vmi_free_unicode_str(cmdline_us);

    if (imagepath_us)
        vmi_free_unicode_str(imagepath_us);

    if (dllpath_us)
        vmi_free_unicode_str(dllpath_us);

    if (proc_data.name)
        g_free((gpointer)proc_data.name);
}

static event_response_t process_creation_return_hook(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    auto params = get_trap_params<process_creation_result_t>(info);

    if (!params->verify_result_call_params(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    addr_t user_process_parameters_addr = params->user_process_parameters_addr;
    addr_t new_thread_handle_addr = params->new_thread_handle_addr;
    addr_t new_process_handle_addr = params->new_process_handle_addr;
    reg_t status = info->regs->rax;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = new_process_handle_addr
    );

    addr_t new_process_handle;
    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &new_process_handle))
        new_process_handle = 0;

    ctx.addr = new_thread_handle_addr;
    addr_t new_thread_handle;
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &new_thread_handle))
        new_thread_handle = 0;

    drakvuf_release_vmi(drakvuf);

    vmi_pid_t new_pid;
    if (!drakvuf_get_pid_from_handle(drakvuf, info, new_process_handle, &new_pid))
        new_pid = 0;

    uint32_t new_tid;
    if (!drakvuf_get_tid_from_handle(drakvuf, info, new_thread_handle, &new_tid))
        new_tid = 0;

    created_process child;
    auto creation = plugin->creating.find(info->proc_data.tid);
    if (creation != plugin->creating.end())
    {
        child = creation->second;
        plugin->creating.erase(creation);
    }

    print_process_creation_result(plugin, drakvuf, info, status, new_process_handle, new_pid, new_thread_handle, new_tid, user_process_parameters_addr, child);

    auto started = plugin->starting.find(child.pid);
    if (child.pid && started != plugin->starting.end())
    {
        started->second.announced = true;
        // It runs already: its creator did not ask for a suspended one
        if (started->second.tid)
            print_process_start(plugin, drakvuf, info, child.pid);
    }

    plugin->destroy_trap(info->trap);
    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t process_create_ex_return_hook(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    auto params = get_trap_params<process_create_ex_result_t>(info);

    if (!params->verify_result_call_params(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    addr_t process_handle_addr = params->process_handle_addr;
    reg_t status = info->regs->rax;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = process_handle_addr
    );

    addr_t process_handle;
    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &process_handle))
        process_handle = 0;

    drakvuf_release_vmi(drakvuf);

    vmi_pid_t new_pid;
    if (!drakvuf_get_pid_from_handle(drakvuf, info, process_handle, &new_pid))
        new_pid = 0;

    addr_t process, dtb;
    proc_data_t proc_data{};
    if (drakvuf_get_process_by_pid(drakvuf, new_pid, &process, &dtb))
    {
        drakvuf_get_process_data(drakvuf, process, &proc_data);
    }

    fmt::print(plugin->m_output_format, "procmon", drakvuf, info,
        keyval("Status", fmt::Xval(status)),
        keyval("ProcessHandle", fmt::Xval(process_handle)),
        keyval("DesiredAccess", fmt::Xval(params->desired_access)),
        keyval("ObjectAttributes", fmt::Xval(params->object_attributes_addr)),
        keyval("ParentProcess", fmt::Xval(params->parent_process)),
        keyval("Flags", fmt::Xval(params->flags)),
        keyval("SectionHandle", fmt::Xval(params->section_handle)),
        keyval("DebugPort", fmt::Xval(params->debug_port)),
        keyval("ExceptionPort", fmt::Xval(params->exception_port)),
        keyval("JobMemberLevel", fmt::Nval(params->job_member_level)),
        keyval("NewPid", fmt::Nval(new_pid)),
        keyval("Bitness", fmt::Nval(static_cast<int>(proc_data.bitness)))
    );

    if (proc_data.name)
        g_free((gpointer)proc_data.name);

    plugin->destroy_trap(info->trap);
    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t create_user_process_hook(
    drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    addr_t process_handle_addr,
    addr_t thread_handle_addr,
    addr_t user_process_parameters_addr)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    auto trap = plugin->register_trap<process_creation_result_t>(
            info,
            process_creation_return_hook,
            breakpoint_by_pid_searcher());

    if (!trap)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = get_trap_params<process_creation_result_t>(trap);
    params->set_result_call_params(info);
    params->new_process_handle_addr = process_handle_addr;
    params->new_thread_handle_addr = thread_handle_addr;
    params->user_process_parameters_addr = user_process_parameters_addr;
    // insert_thread_hook_cb says which process this call makes
    plugin->creating[info->proc_data.tid] = {};
    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t create_process_ex_hook(
    drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    addr_t process_handle_addr,
    uint32_t desired_access,
    addr_t object_attributes_addr,
    uint64_t parent_process,
    uint32_t flags,
    uint64_t section_handle,
    uint64_t debug_port,
    uint64_t exception_port,
    uint32_t job_member_level)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    auto trap = plugin->register_trap<process_create_ex_result_t>(
            info,
            process_create_ex_return_hook,
            breakpoint_by_pid_searcher());

    if (!trap)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = get_trap_params<process_create_ex_result_t>(trap);

    params->set_result_call_params(info);
    params->process_handle_addr = process_handle_addr;
    params->desired_access = desired_access;
    params->object_attributes_addr = object_attributes_addr;
    params->parent_process = parent_process;
    params->flags = flags;
    params->section_handle = section_handle;
    params->debug_port = debug_port;
    params->exception_port = exception_port;
    params->job_member_level = job_member_level;
    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t terminate_process_hook(
    drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    addr_t process_handle, addr_t exit_status)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    retry_process_start(plugin, drakvuf, info);

    vmi_pid_t exit_pid;
    if (!drakvuf_get_pid_from_handle(drakvuf, info, process_handle, &exit_pid))
        exit_pid = 0;

    char exit_status_buf[NTSTATUS_MAX_FORMAT_STR_SIZE] = {0};
    const char* exit_status_str = ntstatus_to_string(ntstatus_t(exit_status));
    if (!exit_status_str)
        exit_status_str = ntstatus_format_string(ntstatus_t(exit_status), exit_status_buf, sizeof(exit_status_buf));

    fmt::print(plugin->m_output_format, "procmon", drakvuf, info,
        keyval("ExitPid", fmt::Nval(exit_pid)),
        keyval("ExitStatus", fmt::Xval(exit_status)),
        keyval("ExitStatusStr", fmt::Qstr(exit_status_str))
    );

    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t clean_process_address_space_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    // PEPROCESS Process
    addr_t cleaned_process_base = drakvuf_get_function_argument(drakvuf, info, 1);
    vmi_pid_t exit_pid;
    if (!drakvuf_get_process_pid(drakvuf, cleaned_process_base, &exit_pid))
        exit_pid = -1;

    // Kept while its creation is still to be printed, and its start after that
    auto child = plugin->starting.find(exit_pid);
    if (child != plugin->starting.end() && (child->second.announced || !child->second.tid))
        plugin->starting.erase(child);

    fmt::print(plugin->m_output_format, "procmon", drakvuf, info,
        keyval("ExitPid", fmt::Nval(exit_pid))
    );

    return VMI_EVENT_RESPONSE_NONE;
}


static event_response_t create_user_process_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // PHANDLE ProcessHandle
    addr_t process_handle_addr = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t thread_handle_addr = drakvuf_get_function_argument(drakvuf, info, 2);
    // PRTL_USER_PROCESS_PARAMETERS RtlUserProcessParameters
    addr_t user_process_parameters_addr = drakvuf_get_function_argument(drakvuf, info, 9);
    return create_user_process_hook(drakvuf, info, process_handle_addr, thread_handle_addr, user_process_parameters_addr);
}

static event_response_t create_process_ex_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // PHANDLE ProcessHandle
    addr_t process_handle_addr = drakvuf_get_function_argument(drakvuf, info, 1);
    uint32_t desired_access  = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t object_attributes_addr  = drakvuf_get_function_argument(drakvuf, info, 3);
    uint64_t parent_process  = drakvuf_get_function_argument(drakvuf, info, 4);
    uint32_t flags  = drakvuf_get_function_argument(drakvuf, info, 5);
    uint64_t section_handle  = drakvuf_get_function_argument(drakvuf, info, 6);
    uint64_t debug_port  = drakvuf_get_function_argument(drakvuf, info, 7);
    uint64_t exception_port  = drakvuf_get_function_argument(drakvuf, info, 8);
    uint32_t job_member_level  = drakvuf_get_function_argument(drakvuf, info, 9);
    return create_process_ex_hook(drakvuf, info, process_handle_addr, desired_access, object_attributes_addr, parent_process, flags, section_handle, debug_port, exception_port, job_member_level);
}

static event_response_t terminate_process_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // HANDLE ProcessHandle
    addr_t process_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    // NTSTATUS ExitStatus
    addr_t exit_status = drakvuf_get_function_argument(drakvuf, info, 2);
    return terminate_process_hook(drakvuf, info, process_handle, exit_status);
}

/*
 * Read as the call comes in, and what is not in memory then once more at its return: the caller can have
 * the CLIENT_ID in a page it never touched, which the kernel brings in. What it cannot be read from even
 * then is null in the record. 0 is no process, and stands for the caller.
 */
static void read_client_id(win_procmon* f, drakvuf_t drakvuf, drakvuf_trap_info_t* info, client_id_t& client)
{
    if (!client.addr || (client.process && client.thread))
        return;

    auto vmi = vmi_lock_guard(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = client.addr
    );
    uint32_t value = 0;
    if (!client.process && VMI_SUCCESS == vmi_read_32(vmi, &ctx, &value))
        client.process = value ? value : info->attached_proc_data.pid;

    ctx.addr = client.addr + f->offsets[CLIENT_ID_UNIQUE_THREAD];
    if (!client.thread && VMI_SUCCESS == vmi_read_32(vmi, &ctx, &value))
        client.thread = value;
}

static std::optional<fmt::Nval<uint32_t>> printable(const std::optional<uint32_t>& id)
{
    if (!id)
        return {};
    return fmt::Nval(*id);
}

static bool nt_success(reg_t status)
{
    return static_cast<int32_t>(status) >= 0;
}

static char* get_client_name(drakvuf_t drakvuf, const client_id_t& client)
{
    char* name = nullptr;
    addr_t process = 0;
    if (client.process && drakvuf_find_process(drakvuf, *client.process, nullptr, &process))
        name = drakvuf_get_process_name(drakvuf, process, true);
    return name ?: g_strdup("<UNKNOWN>");
}

static event_response_t open_process_return_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    auto params = get_trap_params<open_process_result_t>(info);

    if (!params->verify_result_call_params(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = params->process_handle_addr
    );

    // Nothing was opened where the call failed: what is in the variable is the caller's
    const reg_t status = info->regs->rax;
    addr_t process_handle = 0;
    if (nt_success(status))
    {
        auto vmi = vmi_lock_guard(drakvuf);
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &process_handle))
            process_handle = 0;
    }

    read_client_id(plugin, drakvuf, info, params->client);
    char* name = get_client_name(drakvuf, params->client);

    fmt::print(plugin->m_output_format, "procmon", drakvuf, info,
        keyval("Status", fmt::Xval(status)),
        keyval("ProcessHandle", fmt::Xval(process_handle)),
        keyval("DesiredAccess", fmt::Xval(params->desired_access)),
        keyval("ObjectAttributes", fmt::Xval(params->object_attributes_addr)),
        keyval("ClientID", printable(params->client.process)),
        keyval("ClientName", fmt::Qstr(name))
    );

    g_free(name);
    plugin->destroy_trap(info->trap);
    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t open_process_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    auto trap = plugin->register_trap<open_process_result_t>(
            info,
            open_process_return_hook_cb,
            breakpoint_by_pid_searcher());

    if (!trap)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = get_trap_params<open_process_result_t>(trap);

    params->set_result_call_params(info);

    // PHANDLE ProcessHandle
    params->process_handle_addr = drakvuf_get_function_argument(drakvuf, info, 1);

    // ACCESS_MASK DesiredAccess
    params->desired_access = drakvuf_get_function_argument(drakvuf, info, 2);

    // POBJECT_ATTRIBUTES ObjectAttributes
    params->object_attributes_addr = drakvuf_get_function_argument(drakvuf, info, 3);

    // PCLIENT_ID ClientId
    params->client.addr = drakvuf_get_function_argument(drakvuf, info, 4);
    params->client.thread = 0;      // not in the record, so not read
    read_client_id(plugin, drakvuf, info, params->client);
    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t open_thread_return_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    auto params = get_trap_params<open_thread_result_t>(info);

    if (!params->verify_result_call_params(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = params->thread_handle_addr
    );

    // As for a process
    const reg_t status = info->regs->rax;
    addr_t thread_handle = 0;
    if (nt_success(status))
    {
        auto vmi = vmi_lock_guard(drakvuf);
        if (VMI_FAILURE == vmi_read_addr(vmi, &ctx, &thread_handle))
            thread_handle = 0;
    }

    read_client_id(plugin, drakvuf, info, params->client);
    char* name = get_client_name(drakvuf, params->client);

    fmt::print(plugin->m_output_format, "procmon", drakvuf, info,
        keyval("Status", fmt::Xval(status)),
        keyval("ThreadHandle", fmt::Xval(thread_handle)),
        keyval("DesiredAccess", fmt::Xval(params->desired_access)),
        keyval("ObjectAttributes", fmt::Xval(params->object_attributes_addr)),
        keyval("ClientID", printable(params->client.process)),
        keyval("ClientName", fmt::Qstr(name)),
        keyval("UniqueThread", printable(params->client.thread))
    );
    g_free(name);
    plugin->destroy_trap(info->trap);
    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t open_thread_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<win_procmon>(info);
    auto trap = plugin->register_trap<open_thread_result_t>(
            info,
            open_thread_return_hook_cb,
            breakpoint_by_pid_searcher());

    if (!trap)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = get_trap_params<open_thread_result_t>(trap);

    params->set_result_call_params(info);

    // PHANDLE ProcessHandle
    params->thread_handle_addr = drakvuf_get_function_argument(drakvuf, info, 1);

    // ACCESS_MASK DesiredAccess
    params->desired_access = drakvuf_get_function_argument(drakvuf, info, 2);

    // POBJECT_ATTRIBUTES ObjectAttributes
    params->object_attributes_addr = drakvuf_get_function_argument(drakvuf, info, 3);

    // PCLIENT_ID ClientId
    params->client.addr = drakvuf_get_function_argument(drakvuf, info, 4);
    read_client_id(plugin, drakvuf, info, params->client);
    return VMI_EVENT_RESPONSE_NONE;
}

// Memory that is made executable. Private memory is what every program with a compiler of its own does
// that to; the stack of a thread, or the data of an image, is not.
struct executable_memory
{
    const char* type;           // as Windows names it
    const char* use = nullptr;
};

static constexpr uint32_t PAGE_EXECUTE_ANY = 0xf0;
static constexpr uint32_t VAD_IMAGE_MAP = 2;

static bool read_guest(vmi_instance_t vmi, addr_t dtb, addr_t from, void* to, size_t size)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = dtb,
        .addr = from
    );
    return VMI_SUCCESS == vmi_read(vmi, &ctx, size, to, nullptr);
}

// Whether the calling thread has its stack there: where its stack pointer is, also when an exploit has
// moved it into other memory, or where the thread's block says that the stack ends
static bool is_stack(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, const mmvad_info_t& vad)
{
    const auto is_in = [&](addr_t address)
    {
        return address >> 12 >= vad.starting_vpn && address >> 12 <= vad.ending_vpn;
    };
    addr_t sp = 0, frame = 0;
    if (drakvuf_get_user_rsp(drakvuf, info, &sp) && sp && is_in(sp))
        return true;
    if (drakvuf_process_is32bit(drakvuf, info) && drakvuf_get_user_stack32(drakvuf, info, &sp, &frame) && sp && is_in(sp))
        return true;

    constexpr size_t STACK_BASE = 8;    // _NT_TIB.StackBase
    const addr_t teb = drakvuf_get_current_thread_teb(drakvuf, info);
    uint64_t base = 0;
    return teb && read_guest(vmi, info->regs->cr3, teb + STACK_BASE, &base, sizeof(base)) && base && is_in(base - 1);
}

static std::optional<executable_memory> find_executable_memory(win_procmon* plugin, drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t process_handle)
{
    if (drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E)
        return {};

    // PVOID *BaseAddress, PSIZE_T RegionSize
    const addr_t address_ptr = drakvuf_get_function_argument(drakvuf, info, 2), size_ptr = drakvuf_get_function_argument(drakvuf, info, 3);
    auto vmi = vmi_lock_guard(drakvuf);
    uint64_t address = 0, size = 0;
    if (!read_guest(vmi, info->regs->cr3, address_ptr, &address, sizeof(address)) || !read_guest(vmi, info->regs->cr3, size_ptr, &size, sizeof(size)))
        return {};

    const addr_t own = info->attached_proc_data.base_addr;
    addr_t process = own, dtb = 0;
    if (process_handle != ~0ULL && !drakvuf_get_process_by_handle(drakvuf, info, process_handle, &process, &dtb))
        return {};
    mmvad_info_t vad{};
    if (!drakvuf_find_mmvad(drakvuf, process, address, &vad))
        return {};

    if (drakvuf_mmvad_type(drakvuf, &vad) == VAD_IMAGE_MAP)
    {
        executable_memory memory{ "MEM_IMAGE" };
        if (!plugin->image)
            return memory;
        // The kernel protects whole pages, up to that of the last byte
        const uint64_t last_byte = size > ~address ? ~0ULL : address + (size ? size - 1 : 0);
        const uint64_t first = (address >> 12) - vad.starting_vpn;
        const uint64_t last = std::min(last_byte >> 12, vad.ending_vpn) - vad.starting_vpn;
        const auto data = plugin->image->has_data(vad.node_addr, vad.ending_vpn - vad.starting_vpn + 1, first, last,
                [&](addr_t from, void* to, size_t n)
        {
            return read_guest(vmi, info->regs->cr3, from, to, n);
        });
        if (data)
            memory.use = *data ? "IMAGE_DATA" : "IMAGE_CODE";
        return memory;
    }
    if (!drakvuf_mmvad_private_memory(drakvuf, &vad))
        return executable_memory{ "MEM_MAPPED" };
    executable_memory memory{ "MEM_PRIVATE" };
    if (process == own && is_stack(drakvuf, info, vmi, vad))
        memory.use = "STACK";
    return memory;
}

static event_response_t protect_virtual_memory_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // HANDLE ProcessHandle
    uint64_t process_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    // WIN32_PROTECTION_MASK NewProtectWin32
    uint32_t new_protect = drakvuf_get_function_argument(drakvuf, info, 4);

    auto plugin = get_trap_plugin<win_procmon>(info);
    // The loader's first calls are of this kind
    retry_process_start(plugin, drakvuf, info);

    if (new_protect & PAGE_EXECUTE_ANY)
    {
        if (!plugin->image && !plugin->said_no_image)
        {
            plugin->said_no_image = true;
            fmt::print(plugin->m_output_format, "procmon", drakvuf, nullptr,
                keyval("Event", fmt::Rstr("not_tracked")),
                keyval("Reason", fmt::Qstr("the parts of an image are not in this Windows' profile: whether a program makes its data executable is not known"))
            );
        }
        std::optional<fmt::Rstr<const char*>> type, use;
        if (const auto memory = find_executable_memory(plugin, drakvuf, info, process_handle))
        {
            type = fmt::Rstr(memory->type);
            if (memory->use)
                use = fmt::Rstr(memory->use);
        }
        fmt::print(plugin->m_output_format, "procmon", drakvuf, info,
            keyval("ProcessHandle", fmt::Xval(process_handle)),
            keyval("NewProtectWin32", fmt::Qstr(stringify_protection_attributes(new_protect))),
            keyval("MemType", type),
            keyval("MemUse", use)
        );
        return VMI_EVENT_RESPONSE_NONE;
    }

    fmt::print(plugin->m_output_format, "procmon", drakvuf, info,
        keyval("ProcessHandle", fmt::Xval(process_handle)),
        keyval("NewProtectWin32", fmt::Qstr(stringify_protection_attributes(new_protect)))
    );

    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t adjust_privileges_token_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    std::vector<std::pair<std::string, fmt::Aarg>> privileges;
    // Only when it is more than are printed
    std::optional<fmt::Nval<uint32_t>> privilege_count;
    // HANDLE TokenHandle
    uint32_t token_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    bool disable_all = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t newstate_va = drakvuf_get_function_argument(drakvuf, info, 3);

    auto plugin = get_trap_plugin<win_procmon>(info);

    if (disable_all)
        privileges.push_back(keyval("DisableAll", fmt::Nval(1UL)));
    else
    {
        auto vmi = vmi_lock_guard(drakvuf);

        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3
        );

        uint32_t count = 0;
        std::vector<LUID_AND_ATTRIBUTES> newstate;
        auto read = [&](size_t offset, void* to, size_t size)
        {
            ctx.addr = newstate_va + offset;
            return VMI_SUCCESS == vmi_read(vmi, &ctx, size, to, nullptr);
        };
        if (!read_privileges(read, &count, &newstate))
            return VMI_EVENT_RESPONSE_NONE;

        if (count > newstate.size())
            privilege_count = fmt::Nval(count);

        for (auto& privilege : newstate)
            privileges.push_back(stringify_privilege(privilege));
    }

    fmt::print(plugin->m_output_format, "procmon", drakvuf, info,
        keyval("ProcessHandle", fmt::Nval(token_handle)),
        keyval("NewState", privileges),
        keyval("PrivilegeCount", privilege_count)
    );

    return VMI_EVENT_RESPONSE_NONE;
}

static std::optional<image_parts> find_image_parts(drakvuf_t drakvuf)
{
    image_parts parts{};
    addr_t flags = 0, protection = 0;
    size_t last_bit = 0;
    if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_MMVAD", "Subsection", &parts.subsection) ||
        !drakvuf_get_kernel_struct_size(drakvuf, "_CONTROL_AREA", &parts.control_area_size) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "_SUBSECTION", "ControlArea", &parts.control_area) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "_SUBSECTION", "NextSubsection", &parts.next) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "_SUBSECTION", "PtesInSubsection", &parts.ptes) ||
        !drakvuf_get_kernel_struct_member_rva(drakvuf, "_SUBSECTION", "u", &flags) ||
        !drakvuf_get_bitfield_offset_and_size(drakvuf, "_MMSUBSECTION_FLAGS", "Protection", &protection, &parts.protection_bit, &last_bit))
        return {};
    parts.flags = flags + protection;
    return parts;
}

static void process_visitor(drakvuf_t drakvuf, addr_t process, void* visitor_ctx)
{
    struct process_visitor_ctx* ctx = reinterpret_cast<struct process_visitor_ctx*>(visitor_ctx);

    proc_data_t data = {};
    if (!drakvuf_get_process_data(drakvuf, process, &data))
    {
        PRINT_DEBUG("Failed to get PID of process 0x%" PRIx64 "\n", process);
        return;
    }

    gint64 t = g_get_real_time();

    fmt::print_running_process(ctx->format, "procmon", drakvuf, t, data);

    g_free(const_cast<char*>(data.name));
}

win_procmon::win_procmon(drakvuf_t drakvuf, output_format_t output) : pluginex(drakvuf, output)
{
    struct process_visitor_ctx ctx = { .format = output };
    drakvuf_enumerate_processes(drakvuf, process_visitor, &ctx);

    if (!drakvuf_get_kernel_struct_members_array_rva(drakvuf, windows_offset_names, this->offsets.size(), this->offsets.data()))
        throw -1;

    // Not in the profile of a 32-bit Windows
    if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_PEB32", "ProcessParameters", &this->peb32_process_parameters))
        this->peb32_process_parameters = 0;

    this->image = find_image_parts(drakvuf);

    breakpoint_in_system_process_searcher bp;
    if (!register_trap(nullptr, create_user_process_hook_cb, bp.for_syscall_name("NtCreateUserProcess")) ||
        !register_trap(nullptr, create_process_ex_hook_cb, bp.for_syscall_name("NtCreateProcessEx")) ||
        !register_trap(nullptr, terminate_process_hook_cb, bp.for_syscall_name("NtTerminateProcess")) ||
        !register_trap(nullptr, clean_process_address_space_hook_cb, bp.for_syscall_name("MmCleanProcessAddressSpace")) ||
        !register_trap(nullptr, open_process_hook_cb, bp.for_syscall_name("NtOpenProcess")) ||
        !register_trap(nullptr, open_thread_hook_cb, bp.for_syscall_name("NtOpenThread")) ||
        !register_trap(nullptr, protect_virtual_memory_hook_cb, bp.for_syscall_name("NtProtectVirtualMemory")) ||
        !register_trap(nullptr, adjust_privileges_token_cb, bp.for_syscall_name("NtAdjustPrivilegesToken")))
    {
        throw -1;
    }

    // Internal functions of the kernel, which another version may not have. Without them the records say
    // that a child's own parameters are not known (null), and the rest of the plugin works. No limit on
    // their hits: a sample could use it up with threads of its own, and then start what it wants to hide.
    if (!register_trap(nullptr, insert_thread_hook_cb, bp.for_syscall_name("PspInsertThread"), nullptr, UNLIMITED_TTL) ||
        !register_trap(nullptr, begin_thread_hook_cb, bp.for_syscall_name("DbgkCreateThread"), nullptr, UNLIMITED_TTL))
        fprintf(stderr, "[PROCMON] No hook on PspInsertThread or DbgkCreateThread: command lines are the creator's word\n");
}
