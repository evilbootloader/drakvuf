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

#ifndef LINUX_TRACER_STOP_H
#define LINUX_TRACER_STOP_H

/*
 * A 64-bit system call is hooked where it comes in (do_syscall_64), but the
 * kernel takes its number and arguments from the thread's saved registers only
 * after it has stopped the thread for who traces it, by ptrace or by a seccomp
 * filter that asks a tracer. The tracer can write others there, so a call was
 * reported as the harmless one it came in as.
 *
 * Such a stop is a call of ptrace_notify, which the kernel makes for traced
 * threads alone, and it returns in the thread itself when the tracer is done
 * with it. The registers are read before and after.
 *
 * A 32-bit call needs none of this: ia32_sys_call is called after the stop.
 * KNOWN GAPS: a kernel without ia32_sys_call (before 2024), and a tracer that
 * has the kernel make no call at all (PTRACE_SYSEMU): the call it came in as
 * is reported.
 */

#include <array>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <functional>
#include <utility>

#include <libdrakvuf/libdrakvuf.h>
#include "plugins/helpers/return_tracker.h"
#include "plugins/helpers/vmi_lock_guard.h"

class linux_tracer_stops
{
public:
    static constexpr const char* function = "ptrace_notify";

    struct call
    {
        uint64_t nr = 0;                    // orig_ax
        std::array<uint64_t, 6> args{};

        bool operator==(const call& other) const
        {
            // Of the number the kernel takes the lower half
            return static_cast<uint32_t>(nr) == static_cast<uint32_t>(other.nr) && args == other.args;
        }
    };

    // The call is another one now. `info` is as at the entry of do_syscall_64 with
    // it, in the thread that makes it; `before` is what it was.
    using replaced_cb_t = std::function<void(drakvuf_t, drakvuf_trap_info_t*, const call& before)>;

    linux_tracer_stops(pluginex& plugin, const char* plugin_name, replaced_cb_t cb)
        : cb{ std::move(cb) }, returns{ plugin, plugin_name, return_tracker_mode::kernel, "tracer stop return",
              [this](drakvuf_t drakvuf, drakvuf_trap_info_t* info, stop& at)
    {
        resumed(drakvuf, info, at);
    } }
    {
        static const char* const names[] = { "orig_ax", "di", "si", "dx", "r10", "r8", "r9", "ip" };
        drakvuf_t drakvuf = plugin.drakvuf;
        usable = drakvuf_get_kernel_struct_size(drakvuf, "pt_regs", &regs_size) && regs_size <= std::tuple_size<registers>::value &&
            drakvuf_get_kernel_struct_member_rva(drakvuf, "task_struct", "stack", &task_stack);
        for (size_t i = 0; i < offsets.size(); i++)
            usable = usable && drakvuf_get_kernel_struct_member_rva(drakvuf, "pt_regs", names[i], &offsets[i]) &&
                offsets[i] + 2 * sizeof(uint64_t) <= std::tuple_size<registers>::value;

        has_message = drakvuf_get_kernel_struct_member_rva(drakvuf, "task_struct", "ptrace_message", &task_message);
        addr_t thread_info = 0, status = 0;
        has_status = drakvuf_get_kernel_struct_member_rva(drakvuf, "task_struct", "thread_info", &thread_info) &&
            drakvuf_get_kernel_struct_member_rva(drakvuf, "thread_info", "status", &status);
        task_status = thread_info + status;
    }

    // Whether the profile has what this reads
    bool available() const
    {
        return usable;
    }

    // At the entry of ptrace_notify(int exit_code, unsigned long message)
    void stopped(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
    {
        const uint32_t code = drakvuf_get_function_argument(drakvuf, info, 1);
        const uint32_t event = code >> 8;
        if ((code & 0x7f) != SIGTRAP || (event && event != EVENT_SECCOMP))
            return;

        const addr_t task = drakvuf_get_current_process(drakvuf, info);
        if (!task)
            return;
        stop at;
        {
            vmi_reader_guard vmi(drakvuf);
            // Until 5.18 the message was in the task by now and no argument, since then
            // the task has none before the stop
            uint64_t message = 0;
            if (has_message)
                vmi_read_64_va(vmi, task + task_message, 0, &message);
            if (!message)
                message = drakvuf_get_function_argument(drakvuf, info, 2);
            if (!event && message != MESSAGE_ENTRY)
                return;

            uint32_t status = 0;
            if (has_status && VMI_SUCCESS == vmi_read_32_va(vmi, task + task_status, 0, &status) && (status & TS_COMPAT))
                return;

            // task_pt_regs()
            addr_t stack = 0;
            if (VMI_SUCCESS != vmi_read_addr_va(vmi, task + task_stack, 0, &stack))
                return;
            at.pt_regs = stack + THREAD_SIZE - regs_size;
        }
        if (!read_call(drakvuf, info, at.pt_regs, &at.before))
            return;

        if (const addr_t ret_addr = drakvuf_get_function_return_address(drakvuf, info))
            returns.track(drakvuf, info, ret_addr, std::move(at));
    }

private:
    static constexpr addr_t THREAD_SIZE = 16384;
    static constexpr uint32_t EVENT_SECCOMP = 7;            // PTRACE_EVENT_SECCOMP
    static constexpr uint64_t MESSAGE_ENTRY = 1;            // PTRACE_EVENTMSG_SYSCALL_ENTRY
    static constexpr uint32_t TS_COMPAT = 2;                // in a 32-bit call

    struct stop
    {
        addr_t pt_regs = 0;
        call before;

        size_t heap_bytes() const
        {
            return 0;
        }
    };
    using registers = std::array<uint8_t, 256>;

    const replaced_cb_t cb;
    return_tracker<stop> returns;

    size_t regs_size = 0;
    addr_t task_stack = 0;
    addr_t task_message = 0;
    addr_t task_status = 0;
    std::array<addr_t, 8> offsets{};        // of the number, the arguments and ip
    bool usable = false;
    bool has_message = false;
    bool has_status = false;

    bool read_call(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t pt_regs, call* out)
    {
        registers bytes{};
        {
            vmi_reader_guard vmi(drakvuf);
            ACCESS_CONTEXT(ctx,
                .translate_mechanism = VMI_TM_PROCESS_DTB,
                .dtb = info->regs->cr3,
                .addr = pt_regs
            );
            if (VMI_SUCCESS != vmi_read(vmi, &ctx, regs_size, bytes.data(), nullptr))
                return false;
        }
        const auto at = [&](addr_t offset)
        {
            uint64_t value = 0;
            memcpy(&value, &bytes[offset], sizeof(value));
            return value;
        };

        // cs, behind ip, is user mode's: these are the registers of a system call
        if ((at(offsets.back() + sizeof(uint64_t)) & 3) != 3)
            return false;
        out->nr = at(offsets[0]);
        for (size_t i = 0; i < out->args.size(); i++)
            out->args[i] = at(offsets[i + 1]);
        return true;
    }

    void resumed(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const stop& at)
    {
        call now;
        if (!read_call(drakvuf, info, at.pt_regs, &now) || now == at.before)
            return;

        // do_syscall_64(regs, nr) is called with nothing on the stack below them
        x86_registers_t regs = *info->regs;
        regs.rsp = at.pt_regs - sizeof(addr_t);
        regs.rdi = at.pt_regs;
        regs.rsi = static_cast<uint32_t>(now.nr);
        drakvuf_trap_t trap = *info->trap;
        trap.name = "do_syscall_64";
        drakvuf_trap_info_t call_info = *info;
        call_info.regs = &regs;
        call_info.trap = &trap;
        cb(drakvuf, &call_info, at.before);
    }
};

#endif
