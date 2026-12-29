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

#include <algorithm>
#include <array>
#include <fcntl.h>
#include <optional>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include <cpuid.h>

#include <glib.h>
#include <inttypes.h>

#include <libdrakvuf/json-util.h>
#include <libinjector/libinjector.h>

#include "win.h"
#include "win_private.h"
#include "win_minidump.h"
#include "dump_limits.h"
#include "plugins/output_format.h"
#include "plugins/plugin_utils.h"

using namespace procdump2_ns;

#define PROCDUMP2_DEBUG(info, fmt, ...) \
do { \
    PRINT_DEBUG("[PROCDUMP] [%8zu] [%d:%d] " fmt "\n" \
        , info->event_uid \
        , info->attached_proc_data.pid \
        , info->attached_proc_data.tid \
        , ##__VA_ARGS__ \
    ); \
} while (0)

#define PROCDUMP2_DEBUG_CTX(info, ctx, fmt, ...) \
do { \
    PRINT_DEBUG("[PROCDUMP] [%8zu] [%d:%d] [%d:%d] " fmt "\n" \
        , info->event_uid \
        , info->attached_proc_data.pid \
        , info->attached_proc_data.tid \
        , ctx->target_process_pid, to_int(ctx->stage()) \
        , ##__VA_ARGS__ \
    ); \
} while (0)

/*****************************************************************************
 *                             Public interface                              *
 *****************************************************************************/
win_procdump2::win_procdump2(drakvuf_t drakvuf, const procdump2_config* config,
    output_format_t output)
    : pluginex(drakvuf, output)
    , timeout{config->timeout}
    , procdump_dir{config->procdump_dir ?: ""}
    , dump_process_on_finish(config->dump_process_on_finish)
    , dump_new_processes_on_finish(config->dump_new_processes_on_finish)
    , dump_compression{config->dump_compression}
    , pools(std::make_unique<procdump2_ns::pool_manager>())
    , exclude{config->exclude_file, "[PROCDUMP]"}
{
    if (procdump_dir.empty())
        return;

    if (config->disable_kideliverapc_hook &&
        config->disable_kedelayexecutionthread_hook)
    {
        PRINT_DEBUG("[PROCDUMP] WARNING Hooks are disabled: check arguments\n");
        return;
    }

    init_symbols(config->hal_profile);
    init_sys_info();
    init_hooks(config->disable_kedelayexecutionthread_hook,
        config->disable_kideliverapc_hook);

    if (config->dump_new_processes_on_finish)
        for (auto& [pid, process_base] : get_running_processes())
            running_processes_on_start.add(pid, key_of(process_base));
}

win_procdump2::~win_procdump2()
{
}

bool win_procdump2::stop_impl()
{
    if (!begin_stop_at)
        begin_stop_at = g_get_real_time() / G_USEC_PER_SEC;

    if (is_plugin_enabled && !is_stopping())
        start_dump_processes_on_stop();

    if (!is_plugin_active())
        return pluginex::stop_impl();

    print_pending_on_stop();

    return false;
}

bool win_procdump2::has_room(addr_t process_base, vmi_pid_t pid)
{
    if (this->pending.size() < MAX_WAITING_DUMPS)
        return true;
    print_dump_failure(process_base, pid, "Too many processes wait to be dumped");
    return false;
}

void win_procdump2::start_dump_process(vmi_pid_t pid)
{
    // TODO Possibly move after getting correct process base
    addr_t process_base = 0;
    if (!drakvuf_get_process_by_pid(drakvuf, pid, &process_base, nullptr))
        return;

    auto proc_name = drakvuf_get_process_name(drakvuf, process_base, true);
    if (proc_name && exclude.match(proc_name))
    {
        drakvuf_trap_info_t info = {};
        drakvuf_trap_t trap = {};

        g_free(proc_name);

        info.timestamp = g_get_real_time();
        info.trap = &trap;

        if (!drakvuf_get_process_data(drakvuf, process_base, &info.attached_proc_data))
        {
            PRINT_DEBUG("Failed to get data of process 0x%" PRIx64 "\n", process_base);
            return;
        }

        print_dump_exclusion(&info);

        g_free(const_cast<char*>(info.attached_proc_data.name));
        return;
    }
    if (!has_room(process_base, pid))
    {
        g_free(proc_name);
        return;
    }

    auto ctx = std::make_shared<win_procdump2_ctx>(
            false,
            process_base,
            std::string(proc_name ?: ""),
            pid,
            procdumps_count++,
            procdump_dir,
            dump_compression,
            "FinishAnalysis");
    g_free(proc_name);
    ctx->target_process_key = key_of(process_base);
    ctx->need_suspend = true;
    ctx->target.restored = true;

    PRINT_DEBUG("[PROCDUMP] [%#lx:%d:%d] Dispatch new process\n"
        , process_base, pid, to_int(ctx->stage())
    );

    /* Save new target process into the list */
    this->pending[pid] = ctx;
}

/*****************************************************************************
 *                               Hook handlers                               *
 *****************************************************************************/

event_response_t win_procdump2::delay_execution_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    // TODO It is possible that all threads in System process at PASSIVE_LEVEL
    if (4 == info->attached_proc_data.pid)
        return dispatcher(info);

    return VMI_EVENT_RESPONSE_NONE;
}

/* NOTE Used to capture context switch
 *
 * It have been noticed that usual CR3 switch hook leads to errors:
 * - function call injection results in BSOD;
 * - waiting for "IRQL < DISPATCH" takes too long.
 *
 * The syscall hook works better. We capture KiDeliverApc.
 */
event_response_t win_procdump2::deliver_apc_cb(drakvuf_t, drakvuf_trap_info_t* info)
{
    std::string proc_name{info->attached_proc_data.name ?: ""};
    if (proc_name.find("lsass")    != std::string::npos ||
        proc_name.find("csrss")    != std::string::npos ||
        proc_name.find("conhost")  != std::string::npos ||
        proc_name.find("services") != std::string::npos ||
        proc_name.find("explorer") != std::string::npos ||
        proc_name.find("spoolsv")  != std::string::npos ||
        proc_name.find("lsm")      != std::string::npos ||
        proc_name.find("taskhost") != std::string::npos ||
        proc_name.find("svchost")  != std::string::npos)
    {
        return dispatcher(info);
    }

    return VMI_EVENT_RESPONSE_NONE;
}

bool win_procdump2::dispatch_wakeup(drakvuf_trap_info_t* info,
    std::map<vmi_pid_t, std::shared_ptr<procdump2_ns::win_procdump2_ctx>>& tasks_list)
{
    bool handled = false;
    for (auto it = tasks_list.cbegin(), next_it = it; it != tasks_list.cend(); it = next_it)
    {
        ++next_it;
        auto ctx = it->second;

        bool is_target = drakvuf_check_return_context(drakvuf, info,
                ctx->target.ret_pid,
                ctx->target.ret_tid,
                ctx->target.ret_rsp);
        bool is_host = is_host_for_task(info, ctx);

        if (is_target && dispatch_target_wakeup(info, ctx))
            handled = true;
        if (is_host && dispatch_host_wakeup(info, ctx))
            handled = true;
    }

    return handled;
}

/* TODO Protect working threads from termination with return injection.
 *
 * We should store the std::pair<vmi_pid_t, uint32_t> for monitoring working
 * processes and threads and inject return from `NtTerminateProcess` in such
 * a case.
 *
 * We should add such processes to queue of processes to terminate.
 */
event_response_t win_procdump2::terminate_process_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    PROCDUMP2_DEBUG(info, "NtTerminateProcess(%#lx)",
        drakvuf_get_function_argument(drakvuf, info, 1)
    );

    if (drakvuf_lookup_injection(drakvuf, info))
        drakvuf_remove_injection(drakvuf, info);

    /* Check if current thread is a active one. */
    if (dispatch_wakeup(info, this->active))
        return VMI_EVENT_RESPONSE_NONE;

    /* Check if current thread is a pending one */
    if (dispatch_wakeup(info, this->pending))
        return VMI_EVENT_RESPONSE_NONE;

    /* The host process could become a target one. So dispatch wake up first. */
    dispatch_new(info);

    return VMI_EVENT_RESPONSE_NONE;
}

/* Hook target process address space removal to prevent kernel panic while
 * memory copy.
 *
 * "MmCopyVirtualMemory" locks pages. If target process terminates while still
 * active the "MmCleanProcessAddressSpace" is called and touches locked pages.
 * This result in kernel panic (aka BSOD).
 *
 * The solution is to inject delay execution call until "MmCopyVirtualMemory"
 * finish.
 */
event_response_t win_procdump2::clean_process_memory_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    std::shared_ptr<win_procdump2_ctx> ctx = get_active_task(info);
    if (ctx)
    {
        // TODO Move working thread check into function
        if (this->working_threads.find(ctx->working.ret_tid) !=
            this->working_threads.end())
        {
            if (ctx->stage() == procdump_stage::copy_memory)
                PROCDUMP2_DEBUG_CTX(info, ctx, "\t> Working thread still active. "
                    "BSOD on locked pages could occur"
                );
        }
        else
        {
            // The working thread is not active - finish task
            PROCDUMP2_DEBUG_CTX(info, ctx, "\t> Working thread finished.");
        }
    }

    return VMI_EVENT_RESPONSE_NONE;
}

/*****************************************************************************
 *                               Dispatchers                                 *
 *****************************************************************************/

event_response_t win_procdump2::dispatcher(drakvuf_trap_info_t* info)
{
    if (drakvuf_lookup_injection(drakvuf, info))
        drakvuf_remove_injection(drakvuf, info);

    if (auto ctx = continues_task(info))
    {
        dispatch_active(info, ctx);
        return VMI_EVENT_RESPONSE_NONE;
    }

    /* Check if there is something to processes. */
    if (!is_plugin_active())
    {
        PROCDUMP2_DEBUG(info, "Nothing to dispatch");
        return VMI_EVENT_RESPONSE_NONE;
    }

    /* A thread runs one injected call at a time, and inject_function_call refuses a second one.
     *
     * What was removed above is this trap's own injection only: a call another trap injected
     * (a DLL's pages read in for its hooks, a file being extracted, a delayed host process) may
     * wait for I/O, and the APC that ends the wait comes through here. Such a thread can't
     * work for a task. The task stays pending until an APC is delivered to a free one.
     */
    if (drakvuf_lookup_injection(drakvuf, info) ||
        this->working_threads.find(info->attached_proc_data.tid) != this->working_threads.end())
    {
        PROCDUMP2_DEBUG(info, "Skip thread with an injected call in progress");
        return VMI_EVENT_RESPONSE_NONE;
    }

    /* Search first pending task. */

    /* Ensure that single thread attaches to single target process only.
     *
     * Used MmCopyVirtualmemory wraps KeStackAttachProcess internally. Thus
     * one have to ensure that the thread is not attached to other process.
     *
     * Otherwise one catch BSOD with INVALID_PROCESS_ATTACH_ATTEMPT.
     */
    if (info->proc_data.pid != info->attached_proc_data.pid)
    {
        PROCDUMP2_DEBUG(info, "Skip thread attached to other process");
        return VMI_EVENT_RESPONSE_NONE;
    }

    /* Oldest task first, not lowest PID first.
     *
     * At stop every process started during the analysis is queued
     * (start_dump_processes_on_stop) in the order of the kernel's process
     * list, which is the order they were created in, and DRAKVUF waits for
     * the plug-in a bounded time. The analysed sample is started first, and
     * its processes came out last or not at all when PIDs decided: one dump
     * takes 6 to 35 s on a Windows 11 guest (sandbox job 295f5786,
     * 2026-11-15, whose sample, PID 52, was queued and never dumped).
     */
    std::vector<std::shared_ptr<win_procdump2_ctx>> queue;
    for (auto& [pid, ctx] : this->pending)
        queue.push_back(ctx);
    std::sort(queue.begin(), queue.end(), [](const auto& a, const auto& b)
    {
        return a->idx < b->idx;
    });

    for (auto& ctx : queue)
    {
        // An earlier one may have finished or moved another on
        auto still = this->pending.find(ctx->target_process_pid);
        if (still == this->pending.end() || still->second != ctx)
            continue;
        if (dispatch_pending(info, ctx))
            return VMI_EVENT_RESPONSE_NONE;
    }

    return VMI_EVENT_RESPONSE_NONE;
}

void win_procdump2::dispatch_active(drakvuf_trap_info_t* info, std::shared_ptr<win_procdump2_ctx> ctx)
{
    PROCDUMP2_DEBUG_CTX(info, ctx, "Dispatch active process%s",
        is_timeouted() ? " (timeout)" : ""
    );

    check_stack_marker(info, ctx, ctx->working);

    switch (ctx->stage())
    {
        case procdump_stage::pending:
        case procdump_stage::prepare_minidump:
        case procdump_stage::finished:
        case procdump_stage::timeout:
            dispatch_active_invalid(info, ctx);
            break;

        case procdump_stage::suspend:
            dispatch_active_suspend(info, ctx);
            break;

        case procdump_stage::get_irql:
            dispatch_active_get_irql(info, ctx);
            break;

        case procdump_stage::lookup_process:
            dispatch_active_lookup_process(info, ctx);
            break;

        case procdump_stage::allocate_pool:
            dispatch_active_allocate_pool(info, ctx);
            break;

        case procdump_stage::copy_memory:
            dispatch_active_copy_memory(info, ctx);
            break;

        case procdump_stage::resume:
            dispatch_active_resume(info, ctx);
            break;

        case procdump_stage::deref_process:
            dispatch_active_deref_process(info, ctx);
            break;

        case procdump_stage::target_awaken:
            dispatch_active_target_awaken(info, ctx);
            break;

        case procdump_stage::target_wakeup:
            dispatch_active_target_wakeup(info, ctx);
            break;
    }
}

bool win_procdump2::dispatch_pending(drakvuf_trap_info_t* info, std::shared_ptr<win_procdump2_ctx> ctx)
{
    bool result = false;

    switch (ctx->stage())
    {
        case procdump_stage::pending:
            result = dispatch_pending_pending(info, ctx);
            break;

        case procdump_stage::suspend:
            result = dispatch_pending_suspend(info, ctx);
            break;

        default:
            PROCDUMP2_DEBUG_CTX(info, ctx, "Wait pending stage here");
            break;
    }

    PROCDUMP2_DEBUG_CTX(info, ctx, "Dispatch pending process: %s",
        result ? "take in work" : "leave in queue"
    );

    return result;
}

bool win_procdump2::dispatch_new(drakvuf_trap_info_t* info)
{
    addr_t target_process_base = 0;
    std::string target_process_name;
    vmi_pid_t target_process_pid = 0;
    bool is_hosted = false;
    bool ends = false;
    bool new_task = false;

    if (!dispatch_new_get_target_info(info, target_process_base,
            target_process_name, target_process_pid, is_hosted, ends))
        return false;

    std::shared_ptr<win_procdump2_ctx> ctx;
    if (!this->is_pending_process(target_process_pid))
    {
        if (!has_room(target_process_base, target_process_pid))
            return false;

        new_task = true;
        ctx = std::make_shared<win_procdump2_ctx>(
                is_hosted,
                target_process_base,
                target_process_name,
                target_process_pid,
                procdumps_count++,
                procdump_dir,
                dump_compression,
                "TerminateProcess");
        ctx->target_process_key = key_of(target_process_base);

        this->pending[target_process_pid] = ctx;

        PROCDUMP2_DEBUG_CTX(info, ctx, "Dispatch new process: %s\n",
            target_process_name.data()
        );
    }
    else
    {
        ctx = this->pending[target_process_pid];
        PROCDUMP2_DEBUG_CTX(info, ctx, "Dispatch pending process on terminate: %s",
            target_process_name.data()
        );
    }
    ctx->target_ends |= ends;

    dispatch_new_do_suspend(info, ctx, target_process_base, is_hosted, new_task);

    return true;
}

bool win_procdump2::dispatch_host_wakeup(
    drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    auto pidtid = std::pair(info->proc_data.pid, info->proc_data.tid);

    check_stack_marker(info, ctx, ctx->hosts[pidtid]);

    switch (ctx->stage())
    {
        case procdump_stage::resume:
        case procdump_stage::target_awaken:
        case procdump_stage::finished:
        case procdump_stage::target_wakeup:
        case procdump_stage::deref_process:
        case procdump_stage::timeout:
            PROCDUMP2_DEBUG_CTX(info, ctx, "Delayed host process wake up - restore it");
            restore(info, ctx->hosts[pidtid]);
            if (ctx->is_restored())
            {
                ctx->stage(procdump_stage::finished);
                finish_task(info, ctx);
            }
            return true;
        case procdump_stage::prepare_minidump:
        case procdump_stage::suspend:
        case procdump_stage::pending:
        case procdump_stage::get_irql:
        case procdump_stage::lookup_process:
        case procdump_stage::allocate_pool:
        case procdump_stage::copy_memory:
            PROCDUMP2_DEBUG_CTX(info, ctx, "Delayed host process wake up - delay it");
            if (!delay_execution(info, ctx->hosts[pidtid], 500))
                restore(info, ctx->hosts[pidtid]);
            return true;
    }

    return true;
}

bool win_procdump2::dispatch_target_wakeup(
    drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    check_stack_marker(info, ctx, ctx->target);

    PROCDUMP2_DEBUG_CTX(info, ctx, "Suspended target process wake up");

    switch (ctx->stage())
    {
        case procdump_stage::target_awaken:
            return dispatch_target_wakeup_finish_task(info, ctx);

        case procdump_stage::resume:
        case procdump_stage::deref_process:
        case procdump_stage::finished:
        case procdump_stage::timeout:
            return dispatch_target_wakeup_finish_target(info, ctx);

        case procdump_stage::target_wakeup:
            return dispatch_target_wakeup_target_wakeup(info, ctx);

        case procdump_stage::prepare_minidump:
            PROCDUMP2_DEBUG_CTX(info, ctx,
                "WARNING! Taraget wakeup don't handle this stage"
            );
        // fall through
        case procdump_stage::suspend:
        case procdump_stage::pending:
        case procdump_stage::get_irql:
        case procdump_stage::lookup_process:
        case procdump_stage::allocate_pool:
        case procdump_stage::copy_memory:
            return dispatch_target_wakeup_default(info, ctx);
    }

    return true;
}

/*
 * Must be called from working thread only.
 */
void win_procdump2::handle_workig_finish(drakvuf_trap_info_t* info, std::shared_ptr<win_procdump2_ctx> ctx)
{
    g_assert(
        drakvuf_check_return_context(drakvuf, info,
            ctx->working.ret_pid,
            ctx->working.ret_tid,
            ctx->working.ret_rsp)
    );
    g_assert (
        ctx->stage() == procdump_stage::resume ||
        ctx->stage() == procdump_stage::deref_process ||
        ctx->stage() == procdump_stage::target_awaken
    );

    PROCDUMP2_DEBUG_CTX(info, ctx, "Finish worker context");

    /* Assume self-terminating target here. Such a target would
     * remove task after return from PsSuspendProcess.
     *
     * For not self-terminating target this is not the case. The
     * task should be removed here.
     */
    restore_worker(info, ctx);
    if (ctx->is_restored())
    {
        ctx->stage(procdump_stage::finished);
        finish_task(info, ctx);
    }
}

/*****************************************************************************
 *                            Dispatchers helpers                            *
 *****************************************************************************/

void win_procdump2::dispatch_active_invalid(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    PROCDUMP2_DEBUG_CTX(info, ctx,
        "WARNING! Working thread don't handle this stage"
    );
    abort();
}

void win_procdump2::dispatch_active_suspend(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    if (!is_timeouted())
    {
        /* Don't check PsSuspendProcess return code.
         *
         * PsSuspendProcess will only return STATUS_SUCCESS or
         * STATUS_PROCESS_IS_TERMINATING.
         * I believe that both values are acceptible here.
         *
         * After PsSuspendProcess invokation we have to wait until
         * target process would be really suspended. So move the
         * context into pending state.
         */
        restore_worker(info, ctx);
        ctx->stage(procdump_stage::pending);
        this->active.erase(ctx->target_process_pid);
        this->pending[ctx->target_process_pid] = ctx;
    }
    else
    {
        resume(info, ctx);
    }
}

void win_procdump2::dispatch_active_get_irql(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    uint8_t irql = info->regs->rax;
    if (irql >= IRQL_DISPATCH_LEVEL)
    {
        /* The current thread's IRQL is high. Search other one. */
        restore_worker(info, ctx);
        ctx->stage(procdump_stage::pending);
        this->active.erase(ctx->target_process_pid);
        this->pending[ctx->target_process_pid] = ctx;
    }
    else
    {
        if (ctx->referenced_process_base)
            allocate_pool_or_start_copy(info, ctx);
        else
            lookup_process(info, ctx);
    }
}

void win_procdump2::dispatch_active_lookup_process(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    if (info->regs->rax)
    {
        PROCDUMP2_DEBUG_CTX(info, ctx,
            "Resume target process on PsLookupProcessByProcessId fail"
        );
        resume(info, ctx);
        return;
    }

    vmi_lock_guard vmi(drakvuf);
    ACCESS_CONTEXT(vmi_ctx);
    vmi_ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    vmi_ctx.dtb = info->regs->cr3;
    vmi_ctx.addr = ctx->working.eprocess_va;

    if ( VMI_SUCCESS != vmi_read_addr(vmi, &vmi_ctx, &ctx->referenced_process_base))
    {
        PROCDUMP2_DEBUG_CTX(info, ctx,
            "Resume target process on PsLookupProcessByProcessId "
            "read EPROCESS address fail"
        );
        resume(info, ctx);
        return;
    }

    PROCDUMP2_DEBUG_CTX(info, ctx,
        "PsLookupProcessByProcessId returned %#lx"
        " (unreferenced is %#lx)"
        , ctx->referenced_process_base
        , ctx->target_process_base()
    );

    if (is_timeouted())
    {
        resume(info, ctx);
    }
    else if (ctx->need_suspend)
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Suspend target process");
        if (suspend(info, ctx, ctx->working))
        {
            ctx->stage(procdump_stage::suspend);
            ctx->need_suspend = false;
        }
        else
            requeue_task(info, ctx, false);
    }
    else
    {
        allocate_pool_or_start_copy(info, ctx);
    }
}

void win_procdump2::dispatch_active_allocate_pool(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    addr_t pool = info->regs->rax;
    if (pool && !is_timeouted() && pools->add(pool))
    {
        ctx->pool = pools->get();
        if (!start_copy_memory(info, ctx))
        {
            PROCDUMP2_DEBUG_CTX(info, ctx,
                "Resume target process on dump start fail"
            );
            resume(info, ctx);
        }
    }
    else
    {
        PROCDUMP2_DEBUG_CTX(info, ctx,
            "Resume target process on pool allocation fail or timeout"
        );
        resume(info, ctx);
    }
}

void win_procdump2::dispatch_active_copy_memory(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    uint32_t read_bytes = 0;
    size_t size = dispatch_active_copy_memory_get_size(info, ctx, read_bytes);
    if (!size)
    {
        ctx->gave_up = true;
        dispatch_active_copy_memory_finish(info, ctx);
        return;
    }

    // Dump data region (not memory-mapped file) with zeroes
    if (size < ctx->current_dump_size &&
        !ctx->is_current_memory_mapped_file)
    {
        for (; size < ctx->current_dump_size; size += VMI_PS_4KB)
            dump_zero_page(ctx);
    }

    if (size == ctx->current_dump_size && ctx->vads.empty())
        ctx->copied_all = true;

    if (ctx->copied_all || is_timeouted())
        dispatch_active_copy_memory_finish(info, ctx);
    else if (size == ctx->current_dump_size)
        dispatch_active_copy_memory_dump_next_region(info, ctx);
    else
        dispatch_active_copy_memory_continue_cur_region(info, ctx, size, read_bytes);
}

size_t win_procdump2::dispatch_active_copy_memory_get_size(
    drakvuf_trap_info_t* info, std::shared_ptr<win_procdump2_ctx> ctx,
    uint32_t& read_bytes)
{
    size_t size = 0;

    ACCESS_CONTEXT(vmi_ctx);
    vmi_ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    vmi_ctx.dtb = info->regs->cr3;
    vmi_ctx.addr = ctx->current_read_bytes_va;

    vmi_lock_guard vmi(drakvuf);
    // skip bad block
    (void)vmi_read_32(vmi, &vmi_ctx, &read_bytes);

    /* The count is on the stack of a thread in the guest, where a driver can change it. With more
     * than was asked for the rest of the region would have a size below zero: nearly 2^64 bytes.
     */
    if (read_bytes > ctx->current_dump_size)
        return 0;
    // Pages are copied, so that what follows stays where it belongs in the file
    read_bytes &= ~(VMI_PS_4KB - 1);

    if (read_bytes == ctx->current_dump_size)
    {
        read_vm(info->regs->cr3, ctx, read_bytes);
        size = read_bytes;
    }
    else if (read_bytes == 0)
    {
        dump_zero_page(ctx);
        size = VMI_PS_4KB;
    }
    else
    {
        read_vm(info->regs->cr3, ctx, read_bytes);
        dump_zero_page(ctx);
        size = read_bytes + VMI_PS_4KB;
    }

    return size;
}

void win_procdump2::dispatch_active_copy_memory_finish(
    drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    // The last region have been fully dumped so finish task
    PROCDUMP2_DEBUG_CTX(info, ctx, "Resume target process on %s",
        is_timeouted() ? "timeout" : "dump finish"
    );
    resume(info, ctx);

}

void win_procdump2::dispatch_active_copy_memory_dump_next_region(
    drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    // The region have been fully dumped so go to next one
    auto [region_base, region_size] = get_memory_region(info, ctx);
    PROCDUMP2_DEBUG_CTX(info, ctx, "Copy memory region [%#lx;%#lx]",
        region_base, region_size
    );
    copy_memory(info, ctx, region_base, region_size);
}

void win_procdump2::dispatch_active_copy_memory_continue_cur_region(
    drakvuf_trap_info_t* info, std::shared_ptr<win_procdump2_ctx> ctx,
    size_t size, uint32_t read_bytes)
{
    /* If we have read more any data (assume 4KB at least) then
     * after the last read byte the non-accessible page occur.
     * So skip this page.
     * If zero bytes have been read then the first page is
     * non-accessible. So skip this page.
     */
    auto base = ctx->current_dump_base + size;
    size = ctx->current_dump_size - size;
    PROCDUMP2_DEBUG_CTX(info, ctx,
        "copy_memory: bytes copied %#x before "
        "NO_ACCESS page. Continue with [%#lx;%#lx]",
        read_bytes, base, size
    );
    copy_memory(info, ctx, base, size);
}

void win_procdump2::dispatch_active_resume(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    if (ctx->referenced_process_base)
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Dereference EPROCESS after resuming target process");
        deref_process(info, ctx);
    }
    else
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Skip dereference EPROCESS");
        handle_workig_finish(info, ctx);
    }
}

void win_procdump2::dispatch_active_deref_process(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    PROCDUMP2_DEBUG_CTX(info, ctx, "Dereference done after resume");
    handle_workig_finish(info, ctx);
}

void win_procdump2::dispatch_active_target_awaken(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    PROCDUMP2_DEBUG_CTX(info, ctx, "Target awaken. Workingh tread finish task.");
    handle_workig_finish(info, ctx);
}

void win_procdump2::dispatch_active_target_wakeup(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    PROCDUMP2_DEBUG_CTX(info, ctx, "Target wakeup. Restore worker thread.");
    restore_worker(info, ctx);
}

bool win_procdump2::dispatch_pending_pending(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    if (!is_timeouted() && !ctx->gave_up)
        return dispatch_pending_on_run(info, ctx);
    else
        return dispatch_pending_on_timeout(info, ctx);
}

bool win_procdump2::dispatch_pending_on_run(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    bool result = false;

    if (is_host_of_older(ctx))
    {
        /* Scenario:
            * - On `stop_impl()` two process detected: P1, P2
            * - `PsSuspendProcess` is injected for P1
            * - Wait for P1 suspend or working thread
            * - P2 calls `NtTerminateProcess` for P1
            * - Delay P2 as host
            * - Some working thread takes P2 and injects
            *   PsSuspendProcess
            */
        PROCDUMP2_DEBUG_CTX(info, ctx, "Delay target process as it hosts other target");
    }
    else
    {
        PROCDUMP2_DEBUG_CTX(info, ctx,
            "Check if possible to suspend target process"
        );

        store_worker(info, ctx);
        get_irql(info, ctx);
        result = true;
    }

    return result;
}

bool win_procdump2::dispatch_pending_on_timeout(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    bool result = false;

    if (!ctx->target_suspend_count)
        dispatch_pending_on_timeout_finish(info, ctx);
    else
        result = dispatch_pending_on_timeout_resume(info, ctx);

    return result;
}

void win_procdump2::dispatch_pending_on_timeout_finish(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    PROCDUMP2_DEBUG_CTX(info, ctx, "Skip target process on timeout");

    ctx->stage(procdump_stage::timeout);
    if (ctx->is_restored())
    {
        ctx->stage(procdump_stage::finished);
        finish_task(info, ctx);
    }
}

bool win_procdump2::dispatch_pending_on_timeout_resume(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    bool result = false;
    bool is_suspended = false;
    if ( !drakvuf_is_process_suspended(drakvuf, ctx->target_process_base(), &is_suspended) )
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Failed to check if process suspended");
    }

    if (is_suspended)
    {
        store_worker(info, ctx);

        PROCDUMP2_DEBUG_CTX(info, ctx, "Resume target process on timeout");
        resume(info, ctx);
        result = true;
    }
    return result;
}

bool win_procdump2::dispatch_pending_suspend(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    PROCDUMP2_DEBUG_CTX(info, ctx, "Check if target process suspended");

    bool result = false;
    bool is_suspended = false;
    if ( !drakvuf_is_process_suspended(drakvuf, ctx->target_process_base(), &is_suspended) )
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Failed to check if process suspended");
    }

    if (is_suspended)
    {
        store_worker(info, ctx);

        if (!is_timeouted())
        {
            get_irql(info, ctx);
        }
        else
        {
            PROCDUMP2_DEBUG_CTX(info, ctx, "Resume target process on timeout");
            resume(info, ctx);
        }

        result = true;
    }

    return result;
}

bool win_procdump2::dispatch_new_get_target_info(drakvuf_trap_info_t* info,
    addr_t& target_process_base, std::string& target_process_name,
    vmi_pid_t& target_process_pid, bool& is_hosted, bool& ends)
{
    uint64_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    bool is32bit = (drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E);

    /* Ends the other threads of the caller only. kernel32!ExitProcess calls
     * with it first and then with -1, any other program can go on.
     */
    if (0 == handle)
        return false;

    if ((!is32bit && (0xffffffffffffffff == handle)) || (is32bit && (0xffffffff == handle)))
    {
        is_hosted = false;
        ends = true;
        target_process_base = info->attached_proc_data.base_addr;
        target_process_name = std::string(info->attached_proc_data.name ?: "");
        target_process_pid = info->attached_proc_data.pid;
    }
    else
    {
        addr_t dtb = 0;
        if ( !drakvuf_get_process_by_handle(drakvuf, info, handle, &target_process_base, &dtb) )
            return false;

        /* Delay suspend target process.
         *
         * This is not optimal to delay suspend. But we reuse code path
         * with stop method which implements this logic. Thus we reduce
         * code complexity.
         *
         * A handle to the caller itself is no other process: the caller would
         * wait for its own dump, which waits for the caller.
         */
        is_hosted = target_process_base != info->attached_proc_data.base_addr;

        if ( !drakvuf_get_process_pid(drakvuf, target_process_base, &target_process_pid) )
            return false;

        // TODO Possibly move after getting correct process base
        char* name = drakvuf_get_process_name(drakvuf, target_process_base, true);
        target_process_name = std::string(name ?: "");
        g_free(name);
    }

    /* Don't process known tasks.
     *
     * Withing job main process could terminate every process and then
     * terminate whole job with TerminateJobObject API.
     *
     * On first NtTerminateProcess we add target process into the list.
     * On job termination the target process would NtTerminateProcess(-1).
     *
     * If this true:
     * - Don't create new task.
     * - Return VMI_EVENT_RESPONSE_NONE.
     * - Current process continue execution of NtTerminateProcess.
     * - Target process would resume.
     * - Target process would be suspended with the plug-in.
     */
    // TODO Check that target process would be suspended.
    if (is_active_process(target_process_pid) ||
        is_handled_process(target_process_pid, target_process_base))
    {
        PROCDUMP2_DEBUG(info, "Skip active or finished process %d (%s)",
            target_process_pid, target_process_name.data()
        );
        return false;
    }
    if (!ends)
    {
        const auto key = key_of(target_process_base);
        const auto times = this->finished.times(target_process_pid, key);
        if (times == MAX_DUMPS_OF_ONE)
        {
            print_dump_failure(target_process_base, target_process_pid, "The process was not ended by the calls it was dumped at: the next ones are not waited for");
            // Counted, or it would be said at each of them
            this->finished.add(target_process_pid, key, false);
        }
        if (times >= MAX_DUMPS_OF_ONE)
            return false;
    }

    if (exclude.match(target_process_name))
    {
        // TODO: Print target process name, not current
        print_dump_exclusion(info);
        return false;
    }

    /* Don't handle new processes while stopping to avoid infinite loop.
     *
     * If pending process terminates then handle it as usual.
     */
    if ( is_stopping() && !this->is_pending_process(target_process_pid))
        return false;

    return true;
}

void win_procdump2::dispatch_new_do_suspend(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx, addr_t target_process_base,
    bool is_hosted, bool new_task)
{
    /* Suspend target and/or host processes.
     *
     * If process is self-terminating than inject suspend call here.
     * Otherwise delay suspend of target process and suspend host process here.
     *
     * If later suspended process would be resumed beforehand than it would be
     * suspended once more.
     */
    if (is_hosted)
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Delay host suspend");

        if (new_task)
        {
            ctx->need_suspend = true;
            ctx->target.restored = true;
        }

        ctx->host_processes_bases.emplace(info->attached_proc_data.base_addr);

        auto added_pair = ctx->hosts.emplace(std::piecewise_construct,
                std::forward_as_tuple(std::pair(info->proc_data.pid, info->proc_data.tid)),
                std::forward_as_tuple());
        auto host_context = added_pair.first;

        memcpy(&host_context->second.regs, info->regs, sizeof(x86_registers_t));
        delay_execution(info, host_context->second, 500);
    }
    else
    {
        g_assert(target_process_base);
        ctx->target_process_base(target_process_base);
        PROCDUMP2_DEBUG_CTX(info, ctx, "Suspend self-terminating");
        memcpy(&ctx->target.regs, info->regs, sizeof(x86_registers_t));
        ctx->need_suspend = false;
        if (suspend(info, ctx, ctx->target))
            ctx->stage(procdump_stage::suspend);
        else
            // It terminates now, so there is nothing left to dump
            dispatch_pending_on_timeout_finish(info, ctx);
    }
}

bool win_procdump2::dispatch_target_wakeup_finish_task(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    if (ctx->is_restored())
    {
        ctx->stage(procdump_stage::finished);
        finish_task(info, ctx);
    }
    return false;
}

bool win_procdump2::dispatch_target_wakeup_finish_target(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    restore(info, ctx->target);
    if (ctx->stage() == procdump_stage::resume)
        ctx->stage(procdump_stage::target_awaken);

    if (ctx->is_restored())
    {
        ctx->stage(procdump_stage::finished);
        finish_task(info, ctx);
    }
    return true;
}

bool win_procdump2::dispatch_target_wakeup_target_wakeup(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    // TODO Move working thread check into function
    if (this->working_threads.find(ctx->working.ret_tid) !=
        this->working_threads.end())
    {
        // The working thread is active - keep alive
        PROCDUMP2_DEBUG_CTX(info, ctx,
            "Suspended target process wake up while not finished but "
            "working thread still active - keep alive"
        );
        if (!delay_execution(info, ctx->target, 100))
            restore(info, ctx->target);
    }
    else
    {
        // The working thread is not active - finish task
        PROCDUMP2_DEBUG_CTX(info, ctx,
            "Suspended target process wake up while not finished and "
            "working thread finished - finish the task"
        );

        restore(info, ctx->target);
        ctx->stage(procdump_stage::finished);
        if (ctx->is_restored())
        {
            finish_task(info, ctx);
        }
    }
    return true;
}

bool win_procdump2::dispatch_target_wakeup_default(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    bool suspended = false;
    if (ctx->can_resuspend_target())
    {
        PROCDUMP2_DEBUG_CTX(info, ctx,
            "Suspended target process wake up while not finished "
            "(retries %d)"
            , ctx->target_suspend_count
        );
        suspended = suspend(info, ctx, ctx->target);
    }
    if (!suspended)
    {
        ctx->stage(procdump_stage::target_wakeup);
        dispatch_target_wakeup(info, ctx);
    }
    return true;
}

/*****************************************************************************
 *                             Injection helpers                             *
 *****************************************************************************/

void win_procdump2::allocate_pool_or_start_copy(
    drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    if ( (ctx->pool = this->pools->get()) != 0 )
    {
        if (!start_copy_memory(info, ctx))
        {
            PROCDUMP2_DEBUG_CTX(info, ctx, "Resume target process on dump start fail");
            resume(info, ctx);
        }
    }
    else
    {
        allocate_pool(info, ctx);
    }
}

void win_procdump2::allocate_pool(
    drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 3> args{};
    init_int_argument(&args[0], 0); // NonPagedPool
    init_int_argument(&args[1], ctx->POOL_SIZE_IN_PAGES * VMI_PS_4KB);
    init_int_argument(&args[2], 0);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), malloc_va, ctx->working.set_stack_marker()))
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Failed to inject ExAllocatePoolWithTag");
        requeue_task(info, ctx, false);
        return;
    }

    ctx->working.ret_pid = info->attached_proc_data.pid;
    ctx->working.ret_rsp = regs.rsp;
    ctx->working.ret_tid = info->attached_proc_data.tid;
    ctx->working.restored = false;
    ctx->stage(procdump_stage::allocate_pool);
}

void win_procdump2::copy_memory(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx, addr_t addr, size_t size)
{
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    uint64_t read_bytes = 0;
    std::array<argument, 7> args{};
    init_int_argument(&args[0], ctx->target_process_base());
    init_int_argument(&args[1], addr);
    init_int_argument(&args[2], info->attached_proc_data.base_addr);
    init_int_argument(&args[3], ctx->pool);
    init_int_argument(&args[4], size);
    init_int_argument(&args[5], 0); // UserMode (TODO Is this correct?)
    init_struct_argument(&args[6], read_bytes);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), copy_virt_mem_va, ctx->working.set_stack_marker()))
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Failed to inject MmCopyVirtualMemory");
        requeue_task(info, ctx, true);
        return;
    }

    ctx->current_dump_base = addr;
    ctx->current_dump_size = size;
    ctx->current_read_bytes_va = args[6].data_on_stack;
    ctx->working.ret_pid = info->attached_proc_data.pid;
    ctx->working.ret_rsp = regs.rsp;
    ctx->working.ret_tid = info->attached_proc_data.tid;
    ctx->working.restored = false;
    ctx->stage(procdump_stage::copy_memory);
}

void win_procdump2::get_irql(drakvuf_trap_info_t* info, std::shared_ptr<win_procdump2_ctx> ctx)
{
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    // TODO We should check if CR8 probing would be sufficient and leave comment here.
    if (!inject_function_call(drakvuf, info, &regs, nullptr, 0, current_irql_va, ctx->working.set_stack_marker()))
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Failed to inject KeGetCurrentIrql");
        requeue_task(info, ctx, false);
        return;
    }

    ctx->working.ret_pid = info->attached_proc_data.pid;
    ctx->working.ret_rsp = regs.rsp;
    ctx->working.ret_tid = info->attached_proc_data.tid;
    ctx->working.restored = false;
    ctx->stage(procdump_stage::get_irql);
}

void win_procdump2::lookup_process(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 2> args{};
    addr_t process = 0;

    init_int_argument(&args[0], ctx->target_process_pid);
    init_struct_argument(&args[1], process);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->lookup_process_va, ctx->working.set_stack_marker()))
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Failed to inject PsLookupProcessByProcessId");
        requeue_task(info, ctx, false);
        return;
    }

    ctx->working.ret_pid = info->attached_proc_data.pid;
    ctx->working.ret_rsp = regs.rsp;
    ctx->working.ret_tid = info->attached_proc_data.tid;
    ctx->working.eprocess_va = args[1].data_on_stack;
    ctx->working.restored = false;
    ctx->stage(procdump_stage::lookup_process);
}

void win_procdump2::deref_process(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    g_assert(ctx->referenced_process_base);

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 1> args{};

    init_int_argument(&args[0], ctx->referenced_process_base);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->deref_object_va, ctx->working.set_stack_marker()))
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Failed to inject ObfDereferenceObject");
        // The target runs again: all that is lost is that its EPROCESS keeps a reference
        handle_workig_finish(info, ctx);
        return;
    }

    ctx->working.ret_pid = info->attached_proc_data.pid;
    ctx->working.ret_rsp = regs.rsp;
    ctx->working.ret_tid = info->attached_proc_data.tid;
    ctx->working.restored = false;
    ctx->stage(procdump_stage::deref_process);
}

void win_procdump2::resume(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 1> args{};
    init_int_argument(&args[0], ctx->target_process_base());

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), resume_process_va, ctx->working.set_stack_marker()))
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Failed to inject PsResumeProcess");
        requeue_task(info, ctx, true);
        return;
    }

    ctx->working.ret_pid = info->attached_proc_data.pid;
    ctx->working.ret_rsp = regs.rsp;
    ctx->working.ret_tid = info->attached_proc_data.tid;
    ctx->working.restored = false;
    ctx->stage(procdump_stage::resume);
}

/* Inject PsSuspendProcess for target process. False if the thread refused the call.
 *
 * Notes
 *
 * The callee should set the correct state and save registers or
 * leave them as is.
 */
bool win_procdump2::suspend(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> task_ctx,
    return_ctx& ret_ctx)
{
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 1> args{};
    init_int_argument(&args[0], task_ctx->target_process_base());

    if ( !inject_function_call(drakvuf, info, &regs, args.data(), args.size(),
            suspend_process_va, ret_ctx.set_stack_marker()) )
    {
        PROCDUMP2_DEBUG(info, "Failed to inject PsSuspendProcess");
        return false;
    }

    ret_ctx.ret_pid = info->attached_proc_data.pid;
    ret_ctx.ret_rsp = regs.rsp;
    ret_ctx.ret_tid = info->attached_proc_data.tid;
    ret_ctx.restored = false;
    task_ctx->target_suspend_count++;
    return true;
}

// False if the thread refused the call: it goes on as if it had not been delayed
bool win_procdump2::delay_execution(drakvuf_trap_info_t* info,
    return_ctx& ctx,
    uint16_t msec)
{
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));

    std::array<argument, 3> args{};
    int64_t interval = -10000 * static_cast<int64_t>(msec);

    init_int_argument(&args[0], 0); // KernelMode
    init_int_argument(&args[1], 1); // Alertable
    init_struct_argument(&args[2], interval);

    if (!inject_function_call(drakvuf, info, &regs, args.data(), args.size(), delay_execution_va, ctx.set_stack_marker()))
    {
        PROCDUMP2_DEBUG(info, "Failed to inject KeDelayExecutionThread");
        return false;
    }

    ctx.ret_pid = info->attached_proc_data.pid;
    ctx.ret_rsp = regs.rsp;
    ctx.ret_tid = info->attached_proc_data.tid;
    ctx.restored = false;
    return true;
}

/*****************************************************************************
 *                                 Routines                                  *
 *****************************************************************************/

std::shared_ptr<win_procdump2_ctx> win_procdump2::continues_task(drakvuf_trap_info_t* info)
{
    auto is_working = working_threads.find(info->attached_proc_data.tid) != working_threads.end();
    if (!is_working)
        return nullptr;

    /* If current thread is working one then search for task to continue. */
    PROCDUMP2_DEBUG(info, "Search task to continue");

    for (auto& [pid, ctx]: this->active)
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Check task if to continue");

        if (ctx->stage() == procdump_stage::finished)
        {
            PROCDUMP2_DEBUG_CTX(info, ctx, "The task is finished");
            continue;
        }

        if (drakvuf_check_return_context(drakvuf, info,
                ctx->working.ret_pid,
                ctx->working.ret_tid,
                ctx->working.ret_rsp))
        {
            PROCDUMP2_DEBUG_CTX(info, ctx, "Found task to continue");
            ctx->working.ret_rsp = 0;
            /* Restore stack pointer after injection.
                *
                * This is crucial because lots of injections could exhaust the
                * kernel stack.
                */
            info->regs->rsp = ctx->working.regs.rsp;
            return ctx;
        }
    }

    PROCDUMP2_DEBUG(info, "Working thread failed to get task to continue.");
    return nullptr;
}

void win_procdump2::finish_task(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    if (ctx->close(is_timeouted()))
    {
        save_file_metadata(ctx, &info->attached_proc_data);

        std::optional<fmt::Qstr<const char*>> reason;
        std::optional<fmt::Nval<uint64_t>> written;
        if (ctx->missing)
        {
            reason = fmt::Qstr(ctx->missing);
            written = fmt::Nval(ctx->writer->data_size());
        }
        fmt::print(m_output_format, "procdump", drakvuf, info,
            keyval("TargetPID", fmt::Nval(ctx->target_process_pid)),
            keyval("TargetName", fmt::Estr(ctx->target_process_name)),
            keyval("DumpReason", fmt::Estr(ctx->dump_reason)),
            keyval("DumpSize", fmt::Nval(ctx->size)),
            keyval("SN", fmt::Nval(ctx->idx)),
            keyval("Status", fmt::Estr(ctx->status())),
            keyval("Reason", reason),
            keyval("WrittenSize", written)
        );
    }
    else
        print_dump_failure(ctx->target_process_base(), ctx->target_process_pid, "The file of the dump could not be created");

    this->finished.add(ctx->target_process_pid, ctx->target_process_key, ctx->target_ends);
    if (ctx->pool)
        pools->free(ctx->pool);
    this->active.erase(ctx->target_process_pid);
    this->pending.erase(ctx->target_process_pid);
}

void win_procdump2::print_dump_exclusion(drakvuf_trap_info_t* info)
{
    PROCDUMP2_DEBUG(info, "Skip excluded proces %d (%s)\n"
        , info->attached_proc_data.pid
        , info->attached_proc_data.name
    );
    fmt::print(m_output_format, "procdump_skip", drakvuf, info,
        keyval("Message", fmt::Rstr("Excluded by filter"))
    );
}

// Of the process that has no dump, not of the thread in whose hook that turned out
void win_procdump2::print_dump_failure(addr_t process_base, vmi_pid_t pid, const char* message)
{
    proc_data_t target = {};
    if (!drakvuf_get_process_data(drakvuf, process_base, &target))
        target.pid = pid;

    fmt::print_proc_data(m_output_format, "procdump_fail", drakvuf, target,
        keyval("Message", fmt::Rstr(message))
    );
    g_free(const_cast<char*>(target.name));
}

std::pair<addr_t, size_t> win_procdump2::get_memory_region(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    if (ctx->vads.empty())
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "No VADs left");
        return std::make_pair(0, 0);
    }

    auto& vad = ctx->vads.front();
    PROCDUMP2_DEBUG_CTX(info, ctx,
        "VAD: start %#lx, ptes %zu, idx %#x\n",
        vad.start, vad.total_number_of_ptes, vad.idx
    );

    auto total_number_of_ptes = vad.total_number_of_ptes;
    // Dump first page of memory-mapped files with signle page request.
    auto max_size = (vad.is_memory_mapped_file && vad.idx == 0)
        ? 1
        : ctx->POOL_SIZE_IN_PAGES;

    uint32_t ptes_to_dump = std::min(total_number_of_ptes - vad.idx, max_size);

    if (!ptes_to_dump)
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "No PTEs left");
        return std::make_pair(0, 0);
    }
    if (vad.idx + ptes_to_dump > total_number_of_ptes)
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "PTEs overflow: %#x + %#x > %#lx",
            vad.idx, ptes_to_dump, total_number_of_ptes
        );
        return std::make_pair(0, 0);
    }

    addr_t start_addr = vad.start + vad.idx * VMI_PS_4KB;
    auto size = static_cast<size_t>(ptes_to_dump) * VMI_PS_4KB;
    ctx->is_current_memory_mapped_file = vad.is_memory_mapped_file;

    if (vad.idx + ptes_to_dump == total_number_of_ptes)
        ctx->vads.pop_front();
    else
        vad.idx += ptes_to_dump;

    return std::make_pair(start_addr, size);
}

bool win_procdump2::is_plugin_active()
{
    return !this->active.empty() || !this->pending.empty();
}

bool win_procdump2::is_active_process(vmi_pid_t pid)
{
    // The callback could be called if other thread invokes NtTerminateProcess
    // or as a return path from injected function.
    // In both cases we should not starting process dump again.
    return this->active.find(pid) != this->active.end();
}

bool win_procdump2::is_pending_process(vmi_pid_t pid)
{
    return this->pending.find(pid) != this->pending.end();
}

std::shared_ptr<procdump2_ns::win_procdump2_ctx> win_procdump2::get_active_task(drakvuf_trap_info_t* info)
{
    for (auto& [pid, ctx]: this->active)
    {
        if (info->attached_proc_data.pid == ctx->target_process_pid)
        {
            // The working thread is active - keep alive
            PROCDUMP2_DEBUG_CTX(info, ctx, "Target process destroyed.");
            return ctx;
        }
    }

    return nullptr;
}

bool win_procdump2::is_handled_process(vmi_pid_t pid, addr_t process_base)
{
    const auto key = key_of(process_base);
    return this->finished.ends(pid, key) || (this->finished.has(pid, key) && has_ended(process_base));
}

// Asked of a process that has a dump: one that can't be read gets no second one
bool win_procdump2::has_ended(addr_t process_base)
{
    uint64_t exit_time = 0;
    vmi_lock_guard vmi(drakvuf);
    return !this->exit_time_offset ||
        VMI_SUCCESS != vmi_read_64_va(vmi, process_base + this->exit_time_offset, 0, &exit_time) ||
        exit_time;
}

process_key win_procdump2::key_of(addr_t process_base)
{
    uint64_t create_time = 0;
    if (this->create_time_offset)
    {
        vmi_lock_guard vmi(drakvuf);
        if (VMI_SUCCESS != vmi_read_64_va(vmi, process_base + this->create_time_offset, 0, &create_time))
            create_time = 0;
    }
    return { process_base, create_time };
}

/* Whether the target of the task has a thread that waits to end another process.
 *
 * Only a task that is older than this one counts. Processes can end each other, in a ring of any
 * length: if each waited for the next, none would be dumped. This way the oldest never waits.
 */
bool win_procdump2::is_host_of_older(std::shared_ptr<win_procdump2_ctx> task)
{
    auto is_host = [&](const auto& tasks)
    {
        for (auto& [pid, ctx] : tasks)
            if (ctx->idx < task->idx && ctx->is_hosted && ctx->host_processes_bases.count(task->target_process_base()))
                return true;
        return false;
    };
    return is_host(this->active) || is_host(this->pending);
}

static bool collect_mmvad(drakvuf_t drakvuf, mmvad_info_t* mmvad,
    void* callback_data)
{
    // Set in the kernel's MM_EXECUTE, MM_EXECUTE_READ, _READWRITE and _WRITECOPY, and in no other
    constexpr uint64_t PROTECTION_EXECUTE = 2;

    auto regions = static_cast<std::vector<dump_region>*>(callback_data);
    regions->push_back(
    {
        mmvad->starting_vpn * VMI_PS_4KB,
        (mmvad->ending_vpn - mmvad->starting_vpn + 1) * VMI_PS_4KB,
        drakvuf_mmvad_type(drakvuf, mmvad) == VAD_TYPE_DLL || (drakvuf_mmvad_protection(drakvuf, mmvad) & PROTECTION_EXECUTE),
        mmvad->file_name_ptr > 0,
        drakvuf_mmvad_private_memory(drakvuf, mmvad)
    });
    return false;
}

void win_procdump2::collect_regions(std::shared_ptr<win_procdump2_ctx> ctx)
{
    std::vector<dump_region> regions;
    drakvuf_traverse_mmvad(drakvuf, ctx->target_process_base(), collect_mmvad, &regions);

    addr_t dtb = 0;
    const bool readable = drakvuf_get_page_mode(drakvuf) == VMI_PM_IA32E &&
        drakvuf_get_process_dtb(drakvuf, ctx->target_process_base(), &dtb);

    vmi_lock_guard vmi(drakvuf);
    used_pages pages([&](addr_t addr, page_info_t* page)
    {
        // Without the process's tables everything counts as used
        return !readable || VMI_SUCCESS == vmi_pagetable_lookup_extended(vmi, dtb, addr, page);
    });
    if (limit_regions(regions, pages))
        ctx->missing = "the process has more memory than the limit for one dump (2 GiB)";
    else if (regions.size() > MDMP_MAX_MEMORY_RANGES)
        ctx->missing = "the dump lists only the first 2048 of its memory ranges: the others are in the file without their addresses";

    ctx->vads.clear();
    ctx->size = 0;
    for (const auto& region : regions)
    {
        ctx->vads.push_back({ region.start, region.size / VMI_PS_4KB, 0, region.is_file });
        ctx->size += region.size;
    }
}

bool win_procdump2::prepare_minidump(drakvuf_trap_info_t* info, std::shared_ptr<win_procdump2_ctx> ctx)
{
    ctx->stage(procdump_stage::prepare_minidump);
    if (!ctx->open())
        return false;
    // Get virtual address space map of the process
    collect_regions(ctx);
    if (ctx->vads.empty())
        return false;

    uint32_t time_stamp = g_get_real_time() / G_USEC_PER_SEC;

    bool is32bit = (drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E);

    unicode_string_t* csdversion_us = drakvuf_get_process_csdversion(drakvuf, info->attached_proc_data.base_addr);
    std::wstring csdversion;
    if (csdversion_us)
        csdversion = std::wstring(csdversion_us->contents[0], csdversion_us->contents[csdversion_us->length]);

    vector<struct mdmp_memory_descriptor64> memory_ranges;
    for (const auto& vad: ctx->vads)
    {
        struct mdmp_memory_descriptor64 range(vad.start,
            vad.total_number_of_ptes * VMI_PS_4KB);
        memory_ranges.push_back(range);
    }

    // FIXME Gethere the data from ETHREAD and related structures
    // TODO Store all threads of the process
    struct mdmp_thread thread;
    thread.thread_id = info->attached_proc_data.tid;
    // TODO Get Teb and StackBase from attached thread
    thread.teb = drakvuf_get_current_thread_teb(drakvuf, info);
    thread.stack.start_of_memory_range = drakvuf_get_current_thread_stackbase(drakvuf, info);
    union thread_context thread_ctx;
    // TODO Get registers from attached thread _KTHREAD.TrapFrame
    thread_ctx.set(is32bit, info->regs);

    auto mdmp = minidump(time_stamp,
            is32bit,
            num_cpus,
            win_major,
            win_minor,
            win_build_number,
            vendor,
            version_information,
            feature_information,
            amd_extended_cpu_features,
            csdversion,
            memory_ranges,
    {thread},
    {thread_ctx});

    if (!ctx->writer->append((const uint8_t*)&mdmp, sizeof(mdmp)))
    {
        PROCDUMP2_DEBUG_CTX(info, ctx, "Failed to prepare MiniDump file");
        return false;
    }
    return true;
}

void win_procdump2::dump_zero_page(std::shared_ptr<win_procdump2_ctx> ctx)
{
    uint8_t zeros[VMI_PS_4KB] = {};
    ctx->writer->append(zeros, VMI_PS_4KB);
}

void win_procdump2::read_vm(addr_t dtb,
    std::shared_ptr<win_procdump2_ctx> ctx,
    size_t size)
{
    vmi_lock_guard vmi(drakvuf);

    ACCESS_CONTEXT(vmi_ctx);
    vmi_ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    vmi_ctx.dtb = dtb;
    vmi_ctx.addr = ctx->pool;
    auto num_pages = size / VMI_PS_4KB;
    auto access_ptrs = new void* [num_pages] { 0 };

    if (VMI_SUCCESS == vmi_mmap_guest(vmi, &vmi_ctx, num_pages, PROT_READ, access_ptrs))
    {
        for (size_t i = 0; i < num_pages; ++i)
        {
            if (access_ptrs[i])
            {
                ctx->writer->append(static_cast<uint8_t*>(access_ptrs[i]), VMI_PS_4KB);
                munmap(access_ptrs[i], VMI_PS_4KB);
            }
            else
                dump_zero_page(ctx);
        }
    }
    else
    {
        // unaccessible page, pad with zeros to ensure proper alignment of the data
        for (size_t i = 0; i < num_pages; ++i)
            dump_zero_page(ctx);
    }

    delete[] access_ptrs;
}

void win_procdump2::restore(drakvuf_trap_info_t* info, return_ctx& ctx)
{
    drakvuf_vmi_response_set_gpr_registers(drakvuf, info, &ctx.regs, true);
    ctx.restored = true;
}

void win_procdump2::store_worker(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    // The working thread state must be stored only once before injection starts
    // in the context of working thread
    g_assert(ctx->stage() == procdump_stage::pending ||
        ctx->stage() == procdump_stage::suspend);
    g_assert (this->working_threads.find(info->attached_proc_data.tid) ==
        this->working_threads.end());

    memcpy(&ctx->working.regs, info->regs, sizeof(x86_registers_t));
    ctx->working.restored = false;
    this->working_threads.insert(info->attached_proc_data.tid);
    this->pending.erase(ctx->target_process_pid);
    this->active[ctx->target_process_pid] = ctx;
}

void win_procdump2::restore_worker(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx)
{
    restore(info, ctx->working);

    //This trick prevents to fetching the task from active list
    //while handline KiDeliverApc hook.
    ctx->working.ret_pid = 0;
    this->working_threads.erase(info->attached_proc_data.tid);
}

/* The worker refused an injected call. It goes on with its own work, and the task waits for
 * another one: to start over, or, when the dump has been begun (`give_up`), only to resume the
 * target. A dump is written once from start to end, it can't be taken up in the middle.
 */
void win_procdump2::requeue_task(drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> ctx, bool give_up)
{
    restore_worker(info, ctx);
    ctx->gave_up |= give_up;
    ctx->stage(procdump_stage::pending);
    this->active.erase(ctx->target_process_pid);
    this->pending[ctx->target_process_pid] = ctx;
}

void win_procdump2::save_file_metadata(std::shared_ptr<win_procdump2_ctx> ctx,
    proc_data_t* proc_data)
{
    FILE* fp = fopen((procdump_dir + "/"s + ctx->data_file_name + ".metadata"s).data(), "w");
    if (!fp)
    {
        PRINT_DEBUG("[PROCDUMP] [%d:%d] [%d:%d] "
            "Failed to open metadata file\n"
            , proc_data->pid, proc_data->tid
            , ctx->target_process_pid, to_int(ctx->stage())
        );
        return;
    }

    json_object* jobj = json_object_new_object();
    json_object_object_add(jobj, "DumpSize", json_object_new_string_fmt("0x%" PRIx64, ctx->size));
    json_object_object_add(jobj, "PID", json_object_new_int(proc_data->pid));
    json_object_object_add(jobj, "PPID", json_object_new_int(proc_data->ppid));
    json_object_object_add(jobj, "ProcessName", json_object_new_string(proc_data->name ?: ""));
    json_object_object_add(jobj, "TargetPID", json_object_new_int(ctx->target_process_pid));
    json_object_object_add(jobj, "TargetName", json_object_new_string(ctx->target_process_name.data()));
    json_object_object_add(jobj, "Compression", json_object_new_string(dump_compression_name(dump_compression)));
    json_object_object_add(jobj, "Status", json_object_new_string(ctx->status()));
    json_object_object_add(jobj, "DataFileName", json_object_new_string(ctx->data_file_name.data()));
    json_object_object_add(jobj, "SequenceNumber", json_object_new_int(ctx->idx));
    if (ctx->missing)
    {
        json_object_object_add(jobj, "Truncated", json_object_new_boolean(true));
        json_object_object_add(jobj, "Reason", json_object_new_string(ctx->missing));
        json_object_object_add(jobj, "WrittenSize", json_object_new_string_fmt("0x%" PRIx64, ctx->writer->data_size()));
    }

    fprintf(fp, "%s\n", json_object_get_string(jobj));
    fclose(fp);

    json_object_put(jobj);
}

bool win_procdump2::start_copy_memory(drakvuf_trap_info_t* info, std::shared_ptr<win_procdump2_ctx> ctx)
{
    if (prepare_minidump(info, ctx))
    {
        auto [base, size] = get_memory_region(info, ctx);
        if (base && size)
        {
            PROCDUMP2_DEBUG_CTX(info, ctx, "Copy memory region [%#lx;%#lx]", base, size);
            copy_memory(info, ctx, base, size);
            return true;
        }
    }

    return false;
}

void win_procdump2::check_stack_marker(
    drakvuf_trap_info_t* info,
    std::shared_ptr<win_procdump2_ctx> task,
    return_ctx& stack_holder)
{
    vmi_lock_guard vmi(this->drakvuf);

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.dtb = info->regs->cr3;
    ctx.addr = stack_holder.stack_marker_va();
    uint64_t stack_marker;

    if ( VMI_SUCCESS == vmi_read_64(vmi, &ctx, &stack_marker) &&
        stack_marker != stack_holder.stack_marker())
    {
        PROCDUMP2_DEBUG_CTX(info, task, "Stack marker check failed at %#lx: "
            "expected %#lx, result %#lx\n",
            stack_holder.stack_marker_va(), stack_holder.stack_marker(),
            stack_marker
        );
    }
}

static void process_visitor(drakvuf_t drakvuf, addr_t process, void* visitor_ctx)
{
    auto ctx = reinterpret_cast<std::vector<std::pair<vmi_pid_t, addr_t>>*>(visitor_ctx);

    vmi_pid_t pid = 0;
    if (!drakvuf_get_process_pid(drakvuf, process, &pid))
    {
        PRINT_DEBUG("Failed to get PID of process 0x%" PRIx64 "\n", process);
        return;
    }

    ctx->emplace_back(pid, process);
}

std::vector<std::pair<vmi_pid_t, addr_t>> win_procdump2::get_running_processes()
{
    std::vector<std::pair<vmi_pid_t, addr_t>> processes;
    drakvuf_enumerate_processes(drakvuf, process_visitor, &processes);
    return processes;
}

bool win_procdump2::is_host_for_task(drakvuf_trap_info_t* info, std::shared_ptr<win_procdump2_ctx> ctx)
{
    bool is_host = false;
    auto host_ctx = ctx->hosts.find(std::pair(info->attached_proc_data.pid, info->attached_proc_data.tid));
    if (host_ctx != ctx->hosts.end())
    {
        is_host = drakvuf_check_return_context(drakvuf, info,
                host_ctx->second.ret_pid,
                host_ctx->second.ret_tid,
                host_ctx->second.ret_rsp);
    }
    return is_host;
}

bool win_procdump2::is_timeouted()
{
    if (is_stopping() &&
        timeout &&
        g_get_real_time() / G_USEC_PER_SEC - begin_stop_at > timeout)
    {
        return true;
    }

    return false;
}

void win_procdump2::init_symbols(const char* hal_profile_path)
{
    size_t quad_size = 0;
    win_ver_t winver;
    bool is32bit = (drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E);

    {
        vmi_lock_guard vmi(drakvuf);
        winver = vmi_get_winver(vmi);
    }

    if ( !drakvuf_get_kernel_struct_members_array_rva(drakvuf,
            offset_names, this->offsets.size(), this->offsets.data()) ||
        !drakvuf_get_kernel_struct_size(drakvuf, "_OBJECT_HEADER", &this->object_header_size) ||
        !drakvuf_get_kernel_struct_size(drakvuf, "_QUAD", &quad_size))
    {
        PRINT_DEBUG("[PROCDUMP] Failed to get kernel structs\n");
        throw -1;
    }
    // Without it a process is told from an earlier one with its PID by its object only
    if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_EPROCESS", "CreateTime", &this->create_time_offset))
        PRINT_DEBUG("[PROCDUMP] No _EPROCESS.CreateTime\n");
    if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_EPROCESS", "ExitTime", &this->exit_time_offset))
        PRINT_DEBUG("[PROCDUMP] No _EPROCESS.ExitTime\n");
    // The last member of `nt!_OBJECT_HEADER` is part of `nt!_EPROCESS`. So
    // one should exclude it from `sizeof(struct _OBJECT_HEADER)`.
    this->object_header_size -= quad_size;

    this->malloc_va =
        drakvuf_kernel_symbol_to_va(drakvuf, "ExAllocatePoolWithTag");
    this->suspend_process_va =
        drakvuf_kernel_symbol_to_va(drakvuf, "PsSuspendProcess");
    this->resume_process_va =
        drakvuf_kernel_symbol_to_va(drakvuf, "PsResumeProcess");
    this->copy_virt_mem_va =
        drakvuf_kernel_symbol_to_va(drakvuf, "MmCopyVirtualMemory");
    this->delay_execution_va =
        drakvuf_kernel_symbol_to_va(drakvuf, "KeDelayExecutionThread");
    this->lookup_process_va =
        drakvuf_kernel_symbol_to_va(drakvuf, "PsLookupProcessByProcessId");
    this->deref_object_va =
        drakvuf_kernel_symbol_to_va(drakvuf, "ObDereferenceObject");

    if (!this->malloc_va ||
        !this->suspend_process_va ||
        !this->resume_process_va ||
        !this->copy_virt_mem_va ||
        !this->delay_execution_va ||
        !this->lookup_process_va ||
        !this->deref_object_va)
    {
        PRINT_DEBUG("[PROCDUMP] Failed to get function address\n");
        throw -1;
    }

    if (is32bit && VMI_OS_WINDOWS_7 == winver)
        init_symbol_current_irql_win7x86(hal_profile_path);
    else
        this->current_irql_va =
            drakvuf_kernel_symbol_to_va(drakvuf, "KeGetCurrentIrql");
}

void win_procdump2::init_symbol_current_irql_win7x86(const char* hal_profile_path)
{
    vmi_lock_guard vmi(drakvuf);

    json_object* hal_profile = json_object_from_file(hal_profile_path);
    if (!hal_profile)
    {
        PRINT_DEBUG("Procdump plugin fails to load JSON debug info for hal.dll\n");
        throw -1;
    }

    addr_t func_rva = 0;
    if ( !json_get_symbol_rva(drakvuf, hal_profile, "KeGetCurrentIrql", &func_rva) )
    {
        PRINT_DEBUG("[PROCDUMP] Failed to get RVA of hal!KeGetCurrentIrql\n");
        throw -1;
    }

    addr_t modlist;
    if ( VMI_FAILURE == vmi_read_addr_ksym(vmi, "PsLoadedModuleList", &modlist) )
    {
        PRINT_DEBUG("[PROCDUMP] Couldn't read PsLoadedModuleList\n");
        throw -1;
    }

    addr_t hal_base = 0;
    if ( !drakvuf_get_module_base_addr(drakvuf, modlist, "hal.dll", &hal_base) )
    {
        PRINT_DEBUG("[PROCDUMP] Couldn't find hal.dll\n");
        throw -1;
    }

    this->current_irql_va = hal_base + func_rva;

    json_object_put(hal_profile);
}

void win_procdump2::init_sys_info()
{
    vmi_lock_guard vmi(drakvuf);

    num_cpus = vmi_get_num_vcpus(vmi);
    win_build_info_t build_info;
    if (!vmi_get_windows_build_info(vmi, &build_info))
        throw -1;

    win_build_number = build_info.buildnumber;
    win_major = build_info.major;
    win_minor = build_info.minor;

    uint32_t r0, r1, r2;
    __cpuid(0, r0, vendor[0], vendor[2], vendor[1]);
    __cpuid(1, version_information, r0, r1, feature_information);
    __cpuid(0x80000001, r0, amd_extended_cpu_features, r1, r2);
}

void win_procdump2::init_hooks(bool disable_kedelayexecutionthread_hook,
    bool disable_kideliverapc_hook)
{
    this->terminate_process_hook = createSyscallHook("NtTerminateProcess", &win_procdump2::terminate_process_cb);
    this->clean_process_memory_hook = createSyscallHook("MmCleanProcessAddressSpace", &win_procdump2::clean_process_memory_cb);
    if (!disable_kedelayexecutionthread_hook)
    {
        this->delay_execution_hook = createSyscallHook("KeDelayExecutionThread", &win_procdump2::delay_execution_cb);
        is_plugin_enabled = true;
    }
    if (!disable_kideliverapc_hook)
    {
        this->deliver_apc_hook = createSyscallHook("KiDeliverApc", &win_procdump2::deliver_apc_cb);
        is_plugin_enabled = true;
    }
}

void win_procdump2::print_pending_on_stop()
{
    static size_t counter = 0;
    if (counter++ % 100 == 0)
    {
        for (auto const& task: this->pending)
        {
            auto ctx = task.second;
            PRINT_DEBUG("[PROCDUMP] Pending task on stop: PID=%d, stage %s\n"
                , ctx->target_process_pid, to_str(ctx->stage()).data()
            );
        }

        for (auto const& task: this->active)
        {
            auto ctx = task.second;
            PRINT_DEBUG("[PROCDUMP] Active task on stop: PID=%d, stage %s\n"
                , ctx->target_process_pid, to_str(ctx->stage()).data()
            );
        }
    }
}

void win_procdump2::start_dump_processes_on_stop()
{
    // On first stop call we collect PIDs for dump. In the process list's
    // order, which is the order of creation: the oldest is dumped first
    // (dispatcher).

    std::vector<std::pair<vmi_pid_t, addr_t>> processes;
    addr_t process_base = 0;
    if (dump_process_on_finish && drakvuf_get_process_by_pid(drakvuf, dump_process_on_finish, &process_base, nullptr))
        processes.emplace_back(dump_process_on_finish, process_base);
    if (dump_new_processes_on_finish)
        for (auto& [pid, base] : get_running_processes())
            if (!running_processes_on_start.has(pid, key_of(base)))
                processes.emplace_back(pid, base);

    // Leave out dead or 'dump already in progress' processes
    for (auto& [pid, base] : processes)
        if (!is_pending_process(pid) && !is_active_process(pid) && !is_handled_process(pid, base))
            this->start_dump_process(pid);
}
