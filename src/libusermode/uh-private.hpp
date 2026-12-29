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

#ifndef WIN_USERHOOK_PRIVATE_H
#define WIN_USERHOOK_PRIVATE_H

#include <vector>
#include <memory>
#include <shared_mutex>
#include <set>
#include <map>

#include <glib.h>
#include "plugins/plugins_ex.h"

class userhook; // Forward declaration.

#define VAD_TYPE_DLL 2

enum offset
{
    KTHREAD_TRAPFRAME,
    KTRAP_FRAME_RIP,
    __OFFSET_MAX
};

static const char* offset_names[__OFFSET_MAX][2] =
{
    [KTHREAD_TRAPFRAME] = { "_KTHREAD", "TrapFrame" },
    [KTRAP_FRAME_RIP] = {"_KTRAP_FRAME", "Rip"},
};

/**
 * Running hook helper data structure.
 * Used for passing user arguments and additional data between callbacks.
 */
struct rh_data_t
{
    // Arguments provided by the user.
    addr_t target_process;
    std::string dll_name;
    std::string func_name;
    callback_t cb;
    void* extra;

    // Additional data. Stored here for optimalization.
    target_hook_state state;
    vmi_pid_t target_process_pid;
    uint32_t target_process_tid;
    uint64_t target_process_rsp;
    addr_t target_process_dtb;
    addr_t func_addr;
    x86_registers_t regs;
    bool inject_in_progress{false};

    // We need to pass this around as we need offsets.
    userhook* userhook_plugin;

    rh_data_t(userhook* userhook_plugin, addr_t target_process, vmi_pid_t target_process_pid,
        std::string dll_name, std::string func_name, callback_t cb, void* extra):
        target_process(target_process), dll_name(dll_name), func_name(func_name), cb(cb),
        extra(extra), state(HOOK_FIRST_TRY), target_process_pid(target_process_pid),
        target_process_dtb(), func_addr(), userhook_plugin(userhook_plugin) {}


    static void free_trap(drakvuf_trap_t* trap)
    {
        if (!trap)
            return;

        if (trap->data)
            delete (rh_data_t*) trap->data;

        delete trap;
    }
};

struct dll_t
{
    dll_view_t v;

    // The process's EPROCESS, which is what it is known by when it goes: the
    // PID in there is the guest kernel's to write
    addr_t eprocess{0};

    // one entry per hooked function
    std::vector<hook_target_entry_t> targets;

    // internal, for page faults
    addr_t pf_current_addr;
    addr_t pf_max_addr;

    bool in_progress{false};
    bool shares_image{false};   // counted in userhook::shared_images
    bool has_waiting{false};    // a target is HOOK_WAITING: place_waiting_targets looks here
    x86_registers_t regs;

    uint64_t stack_marker()
    {
        // TODO Set initial random value and print this to log
        return 0x1aef05de1aef05de;
    }

    uint64_t* set_stack_marker()
    {
        m_stack_marker = stack_marker();
        return &m_stack_marker;
    }

    uint64_t stack_marker_va()
    {
        return m_stack_marker;
    }

    uint64_t m_stack_marker;
};

struct protect_virtual_memory_result_t : public call_result_t
{
    protect_virtual_memory_result_t() : call_result_t(), base_address() {}

    addr_t base_address;
};

struct map_view_of_section_result_t : public call_result_t
{
    map_view_of_section_result_t() : call_result_t(), section_handle(), process_handle(), base_address_ptr() {}

    uint64_t section_handle;
    uint64_t process_handle;
    addr_t base_address_ptr;
};

struct copy_on_write_result_t : public call_result_t
{
    copy_on_write_result_t() : call_result_t(), pid(), vaddr(), pte(), old_cow_pa() {}

    // Whose hooks on the old page are placed again. Looked up at the return:
    // the process can be cleaned up before that, and its targets with it.
    vmi_pid_t pid;
    addr_t vaddr;
    addr_t pte;
    addr_t old_cow_pa;
};

class userhook : public pluginex
{
public:
    addr_t copy_virt_mem_va{0};

    userhook(userhook const&) = delete;
    userhook& operator=(userhook const&) = delete;

    virtual bool stop_impl() override;

    std::array<size_t, __OFFSET_MAX> offsets;

    std::vector<usermode_cb_registration> plugins;

    // map pid -> list of loaded/hooked dlls
    std::map<vmi_pid_t, std::vector<dll_t>> loaded_dlls;

    // A process can map one DLL again and again, each view with all its targets
    // and, at an address of its own, breakpoints on the same functions. The hook
    // list names about 70 DLLs, which a program has once each and ntdll twice
    // under WoW64. A target takes about 250 bytes; all processes of a guest
    // with every one of those DLLs would have 300000.
    static constexpr size_t MAX_VIEWS = 256;            // of a process
    static constexpr size_t MAX_TARGETS = 1000000;      // of all together
    size_t tracked_targets = 0;
    std::set<addr_t> full;      // the processes (EPROCESS) past a limit, which has been said

    /*
     * DLL images hooked once for all processes that map them at the same address.
     * Windows maps an image section at one address per boot, onto the same physical
     * pages until a process writes to one of them, so one breakpoint per hooked
     * function serves them all, where each process had its own on the same physical
     * address. A breakpoint calls the target of the process that hit it.
     */
    using image_key_t = std::pair<addr_t, addr_t>;   // first prototype PTE, base address

    struct shared_hook
    {
        image_key_t image;
        size_t slot;                // the target's index in the dll_t of each process
        drakvuf_trap_t* trap;
        addr_t offset;
        std::string name;           // the trap's: the process that hooked it first can go first
    };

    struct shared_image
    {
        unsigned processes{0};      // the dll_t sharing it
        std::vector<std::unique_ptr<shared_hook>> hooks;
    };

    std::map<image_key_t, shared_image> shared_images;

    // loaded_dlls and shared_images: shared by the shared breakpoints' dispatch, which
    // can run on several vCPU threads at once, exclusive in the callbacks changing them
    std::shared_mutex dlls_mtx;

    struct module_context_t
    {
        addr_t eprocess = 0;        // a PID is used again
        std::optional<mmvad_info_t> mmvad;
        bool is_hooked = false;
        // Number of times ntdll.dll's VAD was looked for and not found yet.
        // A handful of retries covers the race where the very first
        // NtMapViewOfSection/NtProtectVirtualMemory call this plugin observes
        // for a brand new, short-lived process (e.g. an out-of-process COM
        // server such as WmiPrvSE.exe) fires before ntdll.dll's VAD is
        // actually visible, which used to make try_hook_ntdll() give up on
        // that process for good.
        unsigned int ntdll_lookup_retries = 0;
    };

    std::map<vmi_pid_t, module_context_t> proc_ntdll;

    // The processes whose own image (the EXE) has been offered to the hook
    // lists, or looked for often enough: EPROCESS and the lookups spent, so a
    // reused pid is another process; and which state of the lists it was
    // offered to, so it is offered again to lists that have grown.
    struct main_image_state
    {
        addr_t eprocess = 0;
        unsigned int lookups = 0;
        uint64_t lists = 0;
    };
    std::map<vmi_pid_t, main_image_state> proc_main_image;

    // Counts the times a plugin's hook list gained entries (drakvuf_userhook_lists_changed)
    uint64_t lists_generation = 0;

    const bool injection_mode;

    // Processes selected by userhooks_set_target_process() and their descendants.
    std::set<std::pair<vmi_pid_t, vmi_pid_t>> target_procs;     // (pid, ppid)
    std::set<std::pair<vmi_pid_t, vmi_pid_t>> not_target_procs; // (pid, ppid)
    bool is_target_process(drakvuf_t drakvuf, const proc_data_t& proc_data);
    int injection_in_progress = 0;
    std::set<std::pair<vmi_pid_t, uint32_t /*tid*/>> pf_in_progress;

    void increment_injection_in_progress_count(const proc_data_t& proc_data);
    void decrement_injection_in_progress_count(const proc_data_t& proc_data);
    bool is_injection_in_progress(drakvuf_t drakvuf, drakvuf_trap_info_t* info) const;
    bool no_injection_in_progress() const;

    static userhook& get_instance(drakvuf_t drakvuf);

    static bool is_supported(drakvuf_t drakvuf);
    void register_plugin(drakvuf_t drakvuf, usermode_cb_registration reg);
    void request_usermode_hook(drakvuf_t drakvuf, const dll_view_t* dll, const plugin_target_config_entry_t* target, callback_t callback, void* extra, bool mt_safe = false);
    void request_userhook_on_running_process(drakvuf_t drakvuf, addr_t target_process, const std::string& dll_name, const std::string& func_name, callback_t cb, void* extra);

    bool add_running_trap(drakvuf_t drakvuf, drakvuf_trap_t* trap);
    void remove_running_trap(drakvuf_t drakvuf, drakvuf_trap_t* trap);

private:
    userhook(drakvuf_t drakvuf, bool injection_mode_enabled); // Force get_instance().
    ~userhook();

    // We need to keep these for memory management purposes.
    // running_traps are traps with data field set to rh_data_t and are used
    // internally inside library.
    std::vector<drakvuf_trap_t*> running_traps;
};

proc_data_t get_proc_data(drakvuf_t drakvuf, const drakvuf_trap_info_t* info);
bool make_trap(vmi_instance_t vmi, drakvuf_t drakvuf, addr_t process_dtb, hook_target_entry_t* target, addr_t exec_func);
bool is_pagetable_loaded(vmi_instance_t vmi, addr_t vaddr, addr_t process_dtb);
void resolve_dll_targets(vmi_instance_t vmi, dll_t* dll_meta, addr_t process_dtb);
void trap_loaded_dll_targets(drakvuf_t drakvuf, dll_t* dll_meta, addr_t process_dtb, const proc_data_t& proc_data);


event_response_t internal_perform_hooking_pf(drakvuf_t drakvuf, drakvuf_trap_info* info, userhook* plugin, dll_t* dll_meta);
event_response_t internal_perform_hooking_injection(drakvuf_t drakvuf, drakvuf_trap_info* info, userhook* plugin, dll_t* dll_meta);

bool inject_copy_memory(userhook* plugin, drakvuf_t drakvuf,
    drakvuf_trap_info_t* info,
    event_response_t (*cb)(drakvuf_t, drakvuf_trap_info_t*),
    uint64_t* stack_marker,
    addr_t addr,
    addr_t* stack_pointer);

event_response_t system_service_handler_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

#endif
