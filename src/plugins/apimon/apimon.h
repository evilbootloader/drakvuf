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

#ifndef APIMON_H
#define APIMON_H

#include <deque>
#include <vector>
#include <map>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <optional>

#include <chrono>

#include <glib.h>
#include <libusermode/userhook.hpp>
#include "plugins/plugins_ex.h"
#include "plugins/helpers/return_tracker.h"
#include "unwind.h"

struct apimon_config
{
    const char* dll_hooks_list;
    const bool print_no_addr;
};

struct apimon_module
{
    std::string name;
    addr_t base;
    size_t size;
    // Mapped from \Windows\System32, \SysWOW64 or \WinSxS: what capemon
    // counts as the DLL ranges a caller is looked for outside of
    bool system;
    addr_t file;    // the view's file, by its name's address in the FILE_OBJECT
    std::chrono::steady_clock::time_point checked_at;
};

// One entry of a call's Arguments: text printed at the hook, or the index of
// an argument whose printer reads an out parameter, printed when the call is
// reported -- at its return
struct apimon_argument
{
    std::string text;
    std::optional<size_t> index;
};

// A hooked call in progress, reported at its return
struct apimon_call
{
    // Of the hook's target, which can be gone before the call returns: its
    // process's hooks go when the guest cleans the process up. The printers
    // are the hook list's, which stays.
    std::string target_name;
    std::string clsid;
    const std::vector<std::unique_ptr<ArgumentPrinter>>* printers;
    std::vector<apimon_argument> args;
    // Every argument's raw value, read at the hook (print_argument)
    std::vector<uint64_t> raw;
    // Where the hooked function returns to, and the first return address on
    // the stack outside the system DLLs (apimon::find_caller)
    addr_t ret_addr;
    addr_t caller;
    bool caller_known;      // or caller is ret_addr because the stack could not be followed
    std::optional<std::string> module_name;
    // Of OutputDebugString only: the thread's last error at the hook (last_error)
    std::optional<uint32_t> error_before;

    size_t heap_bytes() const
    {
        size_t bytes = target_name.capacity() + clsid.capacity() + args.capacity() * sizeof(apimon_argument)
            + raw.capacity() * sizeof(uint64_t) + (module_name ? module_name->capacity() : 0);
        for (const auto& arg : args)
            bytes += arg.text.capacity();
        return bytes;
    }
};

// A module's .pdata, or when it could not be read, since when
struct apimon_unwind_table
{
    std::shared_ptr<const std::vector<x64_unwind::runtime_function>> table;
    std::chrono::steady_clock::time_point failed_at;
};

class apimon: public pluginex
{
public:
    wanted_hooks_t wanted_hooks;

    // What the list has gained while running, a set per time it grew: filled
    // before it is put here and never touched again, as hooks refer to their
    // entries' printers and the hook callback runs on several threads.
    std::deque<std::unique_ptr<wanted_hooks_t>> added_hooks;
    hook_list_tail list_tail;
    bool print_no_addr = false;

    // Take up what the list has gained. Called with the userhook lock held.
    void reload_hooks(drakvuf_t drakvuf);
    // Modules per process, resolved on demand: the hook callbacks run on several vCPU threads at once
    std::mutex procs_mtx;
    std::unordered_map<vmi_pid_t, std::vector<apimon_module>> procs;
    size_t modules = 0;     // of all processes

    apimon(drakvuf_t drakvuf, const apimon_config* config, output_format_t output);
    ~apimon();

    virtual bool stop_impl() override;

    // .pdata per process and module base, read when a caller is first
    // unwound through the module
    std::mutex unwind_mtx;
    std::map<std::pair<vmi_pid_t, addr_t>, apimon_unwind_table> unwind_tables;
    size_t unwind_bytes = 0;

    void forget_modules(vmi_pid_t pid);     // call with procs_mtx held
    std::optional<apimon_module> find_module(drakvuf_t drakvuf, addr_t process, addr_t addr, vmi_pid_t pid);
    std::optional<std::string> resolve_module(drakvuf_t drakvuf, addr_t process, addr_t addr, vmi_pid_t pid);
    std::shared_ptr<const std::vector<x64_unwind::runtime_function>> unwind_table(
        drakvuf_t drakvuf, drakvuf_trap_info* info, const apimon_module& module);
    addr_t find_caller(drakvuf_t drakvuf, drakvuf_trap_info* info, addr_t ret_addr, bool& known);

    // The thread's last error, as the program would be told it; nothing where it cannot be read
    static std::optional<uint32_t> last_error(drakvuf_t drakvuf, drakvuf_trap_info* info);

    // returned: false for a call whose return is not seen. It has no ReturnValue, and what it was
    // to fill in is not in its Arguments.
    void usermode_print(drakvuf_trap_info*, const apimon_call&, std::optional<uint64_t> return_value, bool returned = true);

    // One breakpoint per return address, shared by the calls returning there
    return_tracker<apimon_call> returns;
};

#endif
