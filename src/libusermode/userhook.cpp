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

/**
 * User mode hooking module.
 *
 * (1) Observes when a process is loading a new DLL through the side effects
 * of NtMapViewOfSection or NtProtectVirtualMemory being called.
 * (2) Finds the DLL export information and checks if it's fully readable,
 * if not, triggers a page fault or MmCopyVirutalMemory to force system to load
 * it into memory.
 * (3) Translates given export symbols to virtual addresses, checks if
 * the underlying memory is available (if not, again triggers page fault)
 * and finally adds a standard DRAKVUF trap.
 */

#include <fstream>
#include <sstream>
#include <map>
#include <string>
#include <optional>
#include <stdexcept>

#include <config.h>
#include <glib.h>
#include <inttypes.h>
#include <libvmi/libvmi.h>
#include <libvmi/peparse.h>
#include <libdrakvuf/libdrakvuf.h>
#include <assert.h>
#include <algorithm>

#include "userhook.hpp"
#include "utils.hpp"
#include "uh-private.hpp"
#include "plugins/helpers/trap_owner_scope.h"

static bool g_injection_mode_enabled = false;

void drakvuf_userhook_lists_changed(drakvuf_t drakvuf)
{
    userhook::get_instance(drakvuf).lists_generation++;
}

void userhooks_set_injection_mode(bool enable)
{
    g_injection_mode_enabled = enable;
}

static std::vector<std::string> g_target_processes;

void userhooks_set_target_processes(const std::vector<std::string>& names)
{
    g_target_processes = names;
}

static bool is_target_image_name(const char* path)
{
    if (!path)
        return false;

    // proc_data.name may hold the full path
    const char* base = path;
    for (const char* c = path; *c; c++)
        if (*c == 0x5c || *c == 0x2f)
            base = c + 1;

    return std::any_of(g_target_processes.begin(), g_target_processes.end(),
            [base](const std::string& name)
    {
        return !g_ascii_strcasecmp(base, name.c_str());
    });
}

bool userhook::is_target_process(drakvuf_t drakvuf, const proc_data_t& proc_data)
{
    if (g_target_processes.empty())
        return true;

    // Keyed by ppid as well so that a reused pid is evaluated again.
    const std::pair<vmi_pid_t, vmi_pid_t> key{proc_data.pid, proc_data.ppid};
    if (target_procs.count(key))
        return true;
    if (not_target_procs.count(key))
        return false;

    // The process is selected if it, or any of its ancestors, has one of the
    // target image names. Ancestors are looked up in the live process list since they
    // may have been running before we attached.
    constexpr int max_depth = 32;
    bool found = is_target_image_name(proc_data.name);
    vmi_pid_t ppid = proc_data.ppid;

    for (int depth = 0; !found && depth < max_depth && ppid > 0; depth++)
    {
        addr_t eprocess = 0;
        vmi_pid_t next_ppid = 0;
        if (!drakvuf_find_process(drakvuf, ppid, nullptr, &eprocess) ||
            !drakvuf_get_process_ppid(drakvuf, eprocess, &next_ppid))
            break;

        char* name = drakvuf_get_process_name(drakvuf, eprocess, true);
        found = is_target_image_name(name);
        g_free(name);

        ppid = next_ppid;
    }

    (found ? target_procs : not_target_procs).insert(key);
    return found;
}

userhook& userhook::get_instance(drakvuf_t drakvuf)
{
    static userhook instance(drakvuf, g_injection_mode_enabled);
    return instance;
}

static void wrap_delete(drakvuf_trap_t* trap)
{
    g_slice_free(drakvuf_trap_t, trap);
}

// The data of a shared breakpoint is freed with it: removing it defers the free
// until no vCPU thread runs its callback any more
static void free_shared_trap(drakvuf_trap_t* trap)
{
    delete static_cast<userhook::shared_hook*>(trap->data);
    g_slice_free(drakvuf_trap_t, trap);
}

static std::string drakvuf_read_unicode(drakvuf_t drakvuf, addr_t addr)
{
    std::string str;
    auto vmi = vmi_lock_guard(drakvuf);
    unicode_string_t* us = drakvuf_read_unicode_va(drakvuf, addr, 0);
    if (us && us->contents)
        str.assign(reinterpret_cast<const char*>(us->contents));
    if (us)
        vmi_free_unicode_str(us);
    return str;
}

static status_t read_addr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t base_address_ptr, addr_t* base_address)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = base_address_ptr
    );

    auto vmi = vmi_lock_guard(drakvuf);
    return vmi_read_addr(vmi, &ctx, base_address);
}

proc_data_t get_proc_data(drakvuf_t drakvuf, const drakvuf_trap_info_t* info)
{
    if (VMI_OS_WINDOWS == drakvuf_get_os_type(drakvuf))
        return info->attached_proc_data;
    return info->proc_data;
}

/**
 * Check if this thread is currently in process of loading a DLL.
 * If so, return a pointer to the associated metadata.
 */
static dll_t* get_pending_dll(drakvuf_t drakvuf, drakvuf_trap_info* info, userhook* plugin)
{
    proc_data_t proc_data = get_proc_data(drakvuf, info);
    if (auto it = plugin->loaded_dlls.find(proc_data.pid); it != plugin->loaded_dlls.end())
    {
        for (auto& dll_meta : it->second)
        {
            if (!dll_meta.v.is_hooked && dll_meta.v.tid == proc_data.tid)
                return &dll_meta;
        }
    }

    return nullptr;
}

// Another image than the one that was hooked at this address: no unmapping is
// seen, only what is mapped there next
static bool is_replaced(const dll_t& dll, const mmvad_info_t* mmvad)
{
    return dll.v.mmvad.prototype_pte && mmvad->prototype_pte && dll.v.mmvad.prototype_pte != mmvad->prototype_pte;
}

static bool is_already_hooked(drakvuf_t drakvuf, drakvuf_trap_info* info, userhook* plugin, const mmvad_info_t* mmvad)
{
    proc_data_t proc_data = get_proc_data(drakvuf, info);
    if (auto it = plugin->loaded_dlls.find(proc_data.pid); it != plugin->loaded_dlls.end())
        for (auto const& dll_meta : it->second)
            if (dll_meta.v.real_dll_base == mmvad->starting_vpn << 12 && !is_replaced(dll_meta, mmvad))
                return dll_meta.v.is_hooked;
    return false;
}

static void release_dll(drakvuf_t drakvuf, userhook* plugin, dll_t& dll);

/**
 * Check if DLL is interesting, if so, build a "hooking context" of a DLL. Such context is needed,
 * because user mode hooking is a stateful operation which requires a VM to be un-paused many times.
 */
static dll_t* create_dll_meta(drakvuf_t drakvuf, drakvuf_trap_info* info, userhook* plugin, mmvad_info_t* mmvad)
{
    proc_data_t proc_data = get_proc_data(drakvuf, info);
    addr_t vad_start = mmvad->starting_vpn << 12;
    size_t vad_length = (mmvad->ending_vpn - mmvad->starting_vpn + 1) << 12;

    if (mmvad->file_name_ptr == 0)
    {
        PRINT_DEBUG("[USERHOOK] MMVAD null file name pointer\n");
        return nullptr;
    }

    if (is_already_hooked(drakvuf, info, plugin, mmvad))
    {
        PRINT_DEBUG("[USERHOOK] DLL %d!%llx is already hooked\n", proc_data.pid, (unsigned long long)vad_start);
        return nullptr;
    }

    if (auto it = plugin->loaded_dlls.find(proc_data.pid); it != plugin->loaded_dlls.end())
        for (auto dll = it->second.begin(); dll != it->second.end(); )
        {
            // One still being hooked is its thread's (get_pending_dll)
            if (dll->v.real_dll_base != vad_start || !dll->v.is_hooked || !is_replaced(*dll, mmvad))
            {
                ++dll;
                continue;
            }
            release_dll(drakvuf, plugin, *dll);
            dll = it->second.erase(dll);
        }

    dll_t dll_meta =
    {
        .v.dtb = info->regs->cr3,
        .v.tid = proc_data.tid,
        .v.real_dll_base = vad_start,
        .v.mmvad = *mmvad,
        .v.is_hooked = false,
        .v.is_32bit = proc_data.bitness == PROC_TYPE_32,
        .eprocess = proc_data.base_addr
    };

    auto dll_name = drakvuf_read_unicode(drakvuf, dll_meta.v.mmvad.file_name_ptr);
    if (!dll_name.empty())
        for (auto& reg : plugin->plugins)
            reg.pre_cb(drakvuf, dll_name, (const dll_view_t*)&dll_meta, reg.extra);

    if (dll_meta.targets.empty())
        return nullptr;

    auto known = plugin->loaded_dlls.find(proc_data.pid);
    if ((known != plugin->loaded_dlls.end() && known->second.size() >= userhook::MAX_VIEWS)
        || plugin->tracked_targets + dll_meta.targets.size() > userhook::MAX_TARGETS)
    {
        if (plugin->full.insert(proc_data.base_addr).second)
            for (const auto& reg : plugin->plugins)
                if (reg.limit_cb)
                    reg.limit_cb(drakvuf, proc_data.pid, "too many views of DLLs: what it maps from now on is not hooked", reg.extra);
        return nullptr;
    }

    PRINT_DEBUG("[USERHOOK] Found DLL which is worth processing %llx: %s\n", (unsigned long long)vad_start, dll_name.data());

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = vad_start
    );

    addr_t export_header_rva = 0;
    size_t export_header_size = 0;

    constexpr int MAX_HEADER_BYTES = 1024;   // keep under 1 page
    uint8_t image[MAX_HEADER_BYTES];

    if (auto vmi = vmi_lock_guard(drakvuf);
        VMI_SUCCESS != peparse_get_image(vmi, &ctx, MAX_HEADER_BYTES, image))
        return nullptr;

    void* optional_header = NULL;
    uint16_t magic = 0;

    peparse_assign_headers(image, NULL, NULL, &magic, &optional_header, NULL, NULL);
    export_header_rva = peparse_get_idd_rva(IMAGE_DIRECTORY_ENTRY_EXPORT, &magic, optional_header, NULL, NULL);
    export_header_size = peparse_get_idd_size(IMAGE_DIRECTORY_ENTRY_EXPORT, &magic, optional_header, NULL, NULL);

    if (export_header_rva >= vad_length)
    {
        PRINT_DEBUG("[USERHOOK] Export header RVA is forwarded outside VAD\n");
        return nullptr;
    }
    else if (export_header_size >= vad_length - export_header_rva)
    {
        PRINT_DEBUG("[USERHOOK] Export header size is forwarded outside VAD\n");
        return nullptr;
    }

    dll_meta.pf_current_addr = vad_start + export_header_rva & ~(VMI_PS_4KB - 1);
    dll_meta.pf_max_addr = vad_start + export_header_rva + export_header_size;

    if (dll_meta.pf_max_addr & VMI_PS_4KB)
    {
        dll_meta.pf_max_addr += VMI_PS_4KB;
        dll_meta.pf_max_addr = dll_meta.pf_max_addr & ~(VMI_PS_4KB - 1);
    }

    auto it = plugin->loaded_dlls.emplace(proc_data.pid, std::vector<dll_t>()).first;
    plugin->tracked_targets += dll_meta.targets.size();
    it->second.push_back(std::move(dll_meta));
    return &it->second.back();
}

bool make_trap(vmi_instance_t vmi, drakvuf_t drakvuf, addr_t process_dtb, hook_target_entry_t* target, addr_t exec_func)
{
    if (target->trap)
    {
        PRINT_DEBUG("[USERHOOK] Logical error: make trap on already trapped target\n");
        abort();
    }

    // during CoW we need to find all traps placed on the same physical page
    // that's why we'll manually resolve vaddr and store paddr under trap->breakpoint.addr
    page_info_t page = {};

    if (vmi_pagetable_lookup_extended(vmi, process_dtb, exec_func, &page) != VMI_SUCCESS)
    {
        PRINT_DEBUG("[USERHOOK] Failed to lookup paddr in make_trap\n");
        return false;
    }
    addr_t pa = page.paddr;

    // An export that is data, such as msvcrt's _pgmptr, is never called. Its breakpoint
    // would only copy the page again on every write to it, with the VM paused.
    if (drakvuf_get_page_mode(drakvuf) == VMI_PM_IA32E)
    {
        const auto& entries = page.x86_ia32e;
        addr_t levels = entries.pml4e_value | entries.pdpte_value | entries.pgd_value | entries.pte_value;
        if (VMI_GET_BIT(levels, 63))
        {
            PRINT_DEBUG("[USERHOOK] %s is not in executable memory, not hooked\n", target->target_name.c_str());
            return false;
        }
    }

    drakvuf_trap_t* trap = g_slice_new0(drakvuf_trap_t);
    trap->type = BREAKPOINT;
    trap->name = target->target_name.c_str();
    trap->cb = target->callback;
    trap->data = target;
    trap->breakpoint.lookup_type = LOOKUP_NONE;
    trap->breakpoint.addr_type = ADDR_PA;
    trap->breakpoint.addr = pa;
    trap->ttl = UNLIMITED_TTL;

    if (drakvuf_add_trap(drakvuf, trap))
    {
        target->trap = trap;
        return true;
    }

    PRINT_DEBUG("[USERHOOK] Failed to add trap :(\n");
    g_slice_free(drakvuf_trap_t, trap);
    return false;
}

static userhook::image_key_t image_key(const dll_t& dll)
{
    return { dll.v.mmvad.prototype_pte, dll.v.real_dll_base };
}

// The plugins and hook lists that fill a dll_t are the same in every process, but a
// plugin may hook in some processes only
static bool same_targets(const dll_t& a, const dll_t& b)
{
    if (a.targets.size() != b.targets.size())
        return false;

    for (size_t i = 0; i < a.targets.size(); i++)
    {
        const auto& x = a.targets[i];
        const auto& y = b.targets[i];
        if (x.target_name != y.target_name || x.callback != y.callback || x.plugin != y.plugin)
            return false;
    }
    return true;
}

// A shared breakpoint: calls the target of the process that hit it
static event_response_t shared_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto hook = static_cast<const userhook::shared_hook*>(info->trap->data);
    auto& plugin = userhook::get_instance(drakvuf);

    // A copy: the callback runs without the lock, and nothing holds the guest to
    // cleaning up a process only once its threads are gone. So a callback must not
    // keep a pointer to its target either.
    std::optional<hook_target_entry_t> target;
    {
        std::shared_lock<std::shared_mutex> lock(plugin.dlls_mtx);
        auto it = plugin.loaded_dlls.find(get_proc_data(drakvuf, info).pid);
        if (it == plugin.loaded_dlls.end())
            return VMI_EVENT_RESPONSE_NONE;

        for (auto& dll : it->second)
        {
            if (!dll.shares_image || image_key(dll) != hook->image)
                continue;

            // After a copy-on-write of the page the process has its own breakpoint
            if (dll.targets[hook->slot].shared)
                target.emplace(dll.targets[hook->slot]);
            break;
        }
    }

    // A process whose DLLs were not seen being loaded, not hooked before either
    if (!target)
        return VMI_EVENT_RESPONSE_NONE;

    drakvuf_trap_t trap = *info->trap;
    trap.data = &*target;
    drakvuf_trap_info_t target_info = *info;
    target_info.trap = &trap;
    return target->callback(drakvuf, &target_info);
}

// The first process sharing an image whose processes are hooked
static const dll_t* image_model(userhook* plugin, const userhook::image_key_t& key)
{
    for (const auto& [pid, dlls] : plugin->loaded_dlls)
        for (const auto& dll : dlls)
            if (dll.shares_image && image_key(dll) == key)
                return &dll;
    return nullptr;
}

static void notify_placed(drakvuf_t drakvuf, userhook* plugin, const dll_t& dll, const hook_target_entry_t& target)
{
    const hook_target_view_t placed(target.target_name, target.offset, target.state);
    for (const auto& reg : plugin->plugins)
        if (reg.placed_cb)
            reg.placed_cb(drakvuf, target.pid, &dll.v, placed, reg.extra);
}

static void notify_hooked(drakvuf_t drakvuf, userhook* plugin, dll_t* dll_meta)
{
    std::vector<hook_target_view_t> targets;

    for (const auto& target : dll_meta->targets)
    {
        targets.emplace_back(target.target_name, target.offset, target.state);
    }

    for (const auto& reg : plugin->plugins)
    {
        reg.post_cb(drakvuf, (const dll_view_t*)dll_meta, targets, reg.extra);
    }
    for (const auto& target : dll_meta->targets)
        if (!target.expect.empty() && target.state == HOOK_OK)
            notify_placed(drakvuf, plugin, *dll_meta, target);
}

// Whether a process has the image's page under one of the image's breakpoints. It
// has a page of its own once it was written to, by itself or by who started it,
// and the breakpoint is not on that one. A page it has not touched will be the image's.
static bool has_image_page(vmi_instance_t vmi, addr_t dtb, const userhook::shared_hook& hook, addr_t va)
{
    addr_t pa;
    return VMI_SUCCESS != vmi_pagetable_lookup(vmi, dtb, va, &pa) || pa == hook.trap->breakpoint.addr;
}

/*
 * A process done hooking a DLL: its breakpoints become the image's, or, when another
 * process got there first, its breakpoints are replaced by the image's
 */
static void share_image(drakvuf_t drakvuf, userhook* plugin, dll_t* dll_meta)
{
    if (!dll_meta->v.mmvad.prototype_pte)
        return;

    auto key = image_key(*dll_meta);
    auto it = plugin->shared_images.find(key);
    if (it == plugin->shared_images.end())
    {
        auto& image = plugin->shared_images[key];
        for (size_t i = 0; i < dll_meta->targets.size(); i++)
        {
            auto& target = dll_meta->targets[i];
            if (target.state != HOOK_OK)
                continue;

            auto hook = std::make_unique<userhook::shared_hook>(userhook::shared_hook{ key, i, target.trap, target.offset, target.target_name });
            target.trap->name = hook->name.c_str();
            target.trap->cb = shared_hook_cb;
            target.trap->data = hook.get();
            target.trap->mt_safe = target.mt_safe;
            target.shared = true;
            image.hooks.push_back(std::move(hook));
        }
        image.processes = 1;
        dll_meta->shares_image = true;
        PRINT_DEBUG("[USERHOOK] Shared image 0x%lx at 0x%lx: %zu hooks\n", key.first, key.second, image.hooks.size());
        return;
    }

    auto model = image_model(plugin, key);
    if (!model || !same_targets(*model, *dll_meta))
    {
        PRINT_DEBUG("[USERHOOK] Shared image 0x%lx at 0x%lx: other targets, %zu here and %zu there\n",
            key.first, key.second, dll_meta->targets.size(), model ? model->targets.size() : 0);
        return;
    }
    PRINT_DEBUG("[USERHOOK] Shared image 0x%lx at 0x%lx: joined after hooking\n", key.first, key.second);

    auto vmi = vmi_lock_guard(drakvuf);
    for (const auto& hook : it->second.hooks)
    {
        auto& target = dll_meta->targets[hook->slot];
        if (!has_image_page(vmi, dll_meta->v.dtb, *hook, target.target_addr))
            continue;   // its own breakpoint is on its own page
        if (target.state == HOOK_OK && target.trap)
            drakvuf_remove_trap(drakvuf, target.trap, wrap_delete);
        target.trap = hook->trap;
        target.state = HOOK_OK;
        target.shared = true;
    }
    it->second.processes++;
    dll_meta->shares_image = true;
}

/*
 * A process maps an image that is hooked already: its targets use the image's
 * breakpoints, without hooking anything. The targets that failed to hook in the
 * first process fail here too.
 */
static bool join_shared_image(drakvuf_t drakvuf, userhook* plugin, dll_t* dll_meta, vmi_pid_t pid)
{
    auto key = image_key(*dll_meta);
    auto it = plugin->shared_images.find(key);
    if (!dll_meta->v.mmvad.prototype_pte || it == plugin->shared_images.end())
        return false;

    auto model = image_model(plugin, key);
    if (!model || !same_targets(*model, *dll_meta))
    {
        PRINT_DEBUG("[USERHOOK] Shared image 0x%lx at 0x%lx: other targets, %zu here and %zu there\n",
            key.first, key.second, dll_meta->targets.size(), model ? model->targets.size() : 0);
        return false;
    }

    for (size_t i = 0; i < dll_meta->targets.size(); i++)
    {
        auto& target = dll_meta->targets[i];
        // Unpacked code is on pages of this process's own: not the image's
        // to share, and waited for here as it was there
        target.state = target.expect.empty() ? HOOK_FAILED : HOOK_WAITING;
        dll_meta->has_waiting = dll_meta->has_waiting || !target.expect.empty();
        target.pid = pid;
        target.offset = model->targets[i].offset;
        target.target_addr = model->targets[i].target_addr;
    }

    {
        // One page walk for each page with a hook, of about 1350 hooks in all DLLs
        auto vmi = vmi_lock_guard(drakvuf);
        vmi_v2pcache_flush(vmi, dll_meta->v.dtb);
        for (const auto& hook : it->second.hooks)
        {
            auto& target = dll_meta->targets[hook->slot];
            target.pid = pid;
            if (!has_image_page(vmi, dll_meta->v.dtb, *hook, target.target_addr))
            {
                if (make_trap(vmi, drakvuf, dll_meta->v.dtb, &target, target.target_addr))
                    target.state = HOOK_OK;
                continue;
            }
            target.trap = hook->trap;
            target.state = HOOK_OK;
            target.shared = true;
        }
    }
    it->second.processes++;
    dll_meta->shares_image = true;
    dll_meta->v.is_hooked = true;

    PRINT_DEBUG("[USERHOOK] pid %d: DLL at 0x%lx shares the hooks of its image\n", pid, dll_meta->v.real_dll_base);
    notify_hooked(drakvuf, plugin, dll_meta);
    return true;
}

// A process sharing the image is gone: the image's breakpoints go with the last one
static void release_shared_image(drakvuf_t drakvuf, userhook* plugin, const userhook::image_key_t& key)
{
    auto it = plugin->shared_images.find(key);
    if (it == plugin->shared_images.end() || --it->second.processes)
        return;

    for (auto& hook : it->second.hooks)
    {
        auto data = hook.release();
        drakvuf_remove_trap(drakvuf, data->trap, free_shared_trap);
    }
    plugin->shared_images.erase(it);
}

// The breakpoints of a view that is gone, its process or it alone
static void release_dll(drakvuf_t drakvuf, userhook* plugin, dll_t& dll)
{
    for (auto& target : dll.targets)
    {
        if (target.state == HOOK_OK && !target.shared)
        {
            PRINT_DEBUG("[USERHOOK] Erased trap for pid %d %s\n", target.pid, target.target_name.c_str());
            drakvuf_remove_trap(drakvuf, target.trap, wrap_delete);
        }
    }
    if (dll.shares_image)
        release_shared_image(drakvuf, plugin, image_key(dll));
    plugin->tracked_targets -= dll.targets.size();
}

bool is_pagetable_loaded(vmi_instance_t vmi, addr_t vaddr, addr_t process_dtb)
{
    page_info_t pinfo;
    return vmi_pagetable_lookup_extended(vmi, process_dtb, vaddr, &pinfo) == VMI_SUCCESS;
}

void resolve_dll_targets(vmi_instance_t vmi, dll_t* dll_meta, addr_t process_dtb)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = process_dtb,
        .addr = dll_meta->v.real_dll_base
    );

    for (auto& target : dll_meta->targets)
    {
        if (target.target_addr) continue;

        if (target.type == HOOK_BY_NAME)
        {
            if (vmi_translate_sym2v(vmi, &ctx, target.target_name.data(), &target.target_addr) == VMI_SUCCESS)
            {
                target.offset = target.target_addr - dll_meta->v.real_dll_base;
            }
            else
            {
                PRINT_DEBUG("[USERHOOK] %s: failed to translate symbol to address\n", target.target_name.data());
                target.state = HOOK_FAILED;
            }
        }
        else // HOOK_BY_OFFSET
        {
            target.target_addr = dll_meta->v.real_dll_base + target.offset;
        }
    }
}

// Whether the code a "when:" target waits for is at its address
static bool code_is_there(vmi_instance_t vmi, addr_t process_dtb, const hook_target_entry_t& target)
{
    uint8_t bytes[HOOK_EXPECT_MAX];
    if (target.expect.size() > sizeof(bytes))
        return false;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = process_dtb,
        .addr = target.target_addr
    );
    return VMI_SUCCESS == vmi_read(vmi, &ctx, target.expect.size(), bytes, nullptr)
        && hook_code_matches(target.expect, bytes, target.expect.size());
}

void trap_loaded_dll_targets(drakvuf_t drakvuf, dll_t* dll_meta, addr_t process_dtb, const proc_data_t& proc_data)
{
    auto vmi = vmi_lock_guard(drakvuf);

    for (auto& target : dll_meta->targets)
    {
        if (target.state == HOOK_FIRST_TRY || target.state == HOOK_PAGEFAULT_RETRY)
        {
            addr_t exec_func = target.target_addr;

            // Code that is unpacked later: no page is asked for and nothing
            // is placed until the code is there (place_waiting_targets)
            if (!target.expect.empty() && !code_is_there(vmi, process_dtb, target))
            {
                target.pid = proc_data.pid;
                target.state = HOOK_WAITING;
                dll_meta->has_waiting = true;
                continue;
            }

            if (is_pagetable_loaded(vmi, exec_func, process_dtb))
            {
                target.pid = proc_data.pid;
                if (make_trap(vmi, drakvuf, process_dtb, &target, exec_func))
                    target.state = HOOK_OK;
                else
                    target.state = HOOK_FAILED;
            }
            else if (target.state == HOOK_PAGEFAULT_RETRY)
                target.state = HOOK_FAILED;

            if (target.state == HOOK_OK || target.state == HOOK_FAILED)
            {
                PRINT_DEBUG("[USERHOOK] Hook %s (vaddr = 0x%llx, dll_base = 0x%llx, %s, result = %s)\n",
                    target.target_name.c_str(),
                    (unsigned long long)exec_func,
                    (unsigned long long)dll_meta->v.real_dll_base,
                    dll_meta->v.is_32bit == 1 ? "32bit" : "64bit",
                    target.state == HOOK_OK ? "OK" : "FAIL");
            }
        }
    }
}

static event_response_t perform_hooking(drakvuf_t drakvuf, drakvuf_trap_info* info, userhook* plugin, dll_t* dll_meta)
{
    if (!plugin->is_target_process(drakvuf, get_proc_data(drakvuf, info)))
        return VMI_EVENT_RESPONSE_NONE;

    bool was_hooked = dll_meta->v.is_hooked;

    event_response_t ret;
    if (plugin->injection_mode)
        ret = internal_perform_hooking_injection(drakvuf, info, plugin, dll_meta);
    else
        ret = internal_perform_hooking_pf(drakvuf, info, plugin, dll_meta);

    if (!was_hooked && dll_meta->v.is_hooked)
    {
        share_image(drakvuf, plugin, dll_meta);
        notify_hooked(drakvuf, plugin, dll_meta);
    }

    return ret;
}

static std::optional<mmvad_info_t> get_module_mmvad(drakvuf_t drakvuf, addr_t eprocess, addr_t dll_base)
{
    mmvad_info_t mmvad;
    if (!drakvuf_find_mmvad(drakvuf, eprocess, dll_base, &mmvad))
        return {};

    if (drakvuf_mmvad_type(drakvuf, &mmvad) == VAD_TYPE_DLL)
        return mmvad;

    return {};
}

static event_response_t hook_dll(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t dll_base, userhook* plugin)
{
    auto proc_data = get_proc_data(drakvuf, info);

    dll_t* dll_meta = get_pending_dll(drakvuf, info, plugin);

    if (!dll_meta && !plugin->is_stopping())
    {
        auto mmvad = get_module_mmvad(drakvuf, proc_data.base_addr, dll_base);
        if (mmvad)
            dll_meta = create_dll_meta(drakvuf, info, plugin, &*mmvad);
        if (dll_meta && join_shared_image(drakvuf, plugin, dll_meta, proc_data.pid))
            return VMI_EVENT_RESPONSE_NONE;
    }

    return dll_meta ? perform_hooking(drakvuf, info, plugin, dll_meta) : VMI_EVENT_RESPONSE_NONE;
}

namespace
{
struct ntdll_mmvad_visitor_ctx_t
{
    const userhook* plugin;
    // The system's file, not whatever is called ntdll.dll: who starts a process
    // can map images into it before it runs, below its ntdll too
    const char* path;
    std::optional<mmvad_info_t> mmvad;
    std::optional<mmvad_info_t> elsewhere;  // the first that is only called so
};
} // namespace

static bool find_ntdll_mmvad_visitor(drakvuf_t drakvuf, mmvad_info_t* mmvad, void* callback_data)
{
    auto* vctx = reinterpret_cast<ntdll_mmvad_visitor_ctx_t*>(callback_data);

    if (!mmvad->file_name_ptr)
        return false;

    if (drakvuf_mmvad_type(drakvuf, mmvad) != VAD_TYPE_DLL)
        return false;

    const auto name = drakvuf_read_unicode(drakvuf, mmvad->file_name_ptr);
    if (g_ascii_strcasecmp(name.c_str(), vctx->path))
    {
        if (!vctx->elsewhere && !name.empty() && is_dll_name_matched(name, "ntdll.dll"))
            vctx->elsewhere = *mmvad;
        return false;
    }

    // Another view of the same file can lie below it: ntdll is at the address
    // where other processes have it. The first view until one has been hooked.
    if (!vctx->mmvad)
        vctx->mmvad = *mmvad;
    if (!vctx->plugin->shared_images.count({ mmvad->prototype_pte, mmvad->starting_vpn << 12 }))
        return false;
    vctx->mmvad = *mmvad;
    return true;
}

static void try_hook_ntdll(drakvuf_t drakvuf, drakvuf_trap_info_t* info, userhook* plugin)
{
    auto proc_data = get_proc_data(drakvuf, info);

    // A bounded number of retries covers the race where ntdll.dll's VAD is
    // not visible yet on the very first NtMapViewOfSection/
    // NtProtectVirtualMemory call seen for a brand new process (see
    // ntdll_lookup_retries in uh-private.hpp) instead of giving up on that
    // process for good after a single failed lookup.
    constexpr unsigned int max_ntdll_lookup_retries = 20;

    userhook::module_context_t* ctx = nullptr;
    auto it = plugin->proc_ntdll.find(proc_data.pid);
    if (it != plugin->proc_ntdll.end() && it->second.eprocess != proc_data.base_addr)
    {
        plugin->proc_ntdll.erase(it);
        it = plugin->proc_ntdll.end();
    }
    bool need_lookup = (it == plugin->proc_ntdll.end());
    if (!need_lookup && !it->second.mmvad && it->second.ntdll_lookup_retries < max_ntdll_lookup_retries)
        need_lookup = true;

    if (!need_lookup)
    {
        ctx = &it->second;
    }
    else if (!plugin->is_stopping())
    {
        // Of the two a WoW64 process has, the 32-bit one is what its code calls
        const bool wow64 = proc_data.bitness == PROC_TYPE_32 && drakvuf_get_page_mode(drakvuf) == VMI_PM_IA32E;
        ntdll_mmvad_visitor_ctx_t vctx{ plugin, wow64 ? "\\Windows\\SysWOW64\\ntdll.dll" : "\\Windows\\System32\\ntdll.dll", {}, {} };
        auto& entry = plugin->proc_ntdll[proc_data.pid];
        entry.eprocess = proc_data.base_addr;
        drakvuf_traverse_mmvad(drakvuf, proc_data.base_addr, find_ntdll_mmvad_visitor, &vctx);
        // A Windows that has it in another directory: by its name, in the end
        if (!vctx.mmvad && entry.ntdll_lookup_retries + 1 >= max_ntdll_lookup_retries)
            vctx.mmvad = vctx.elsewhere;
        if (vctx.mmvad)
        {
            entry.mmvad = vctx.mmvad;
        }
        else
        {
            // Not found yet: bump the retry count in place (do not reset an
            // existing entry, or it would retry forever instead of a bounded
            // number of times) and try again on a later call, up to the limit.
            entry.ntdll_lookup_retries++;
        }
        ctx = &entry;
    }

    if (ctx && !ctx->is_hooked && ctx->mmvad)
    {
        auto mmvad = &ctx->mmvad.value();
        if (is_already_hooked(drakvuf, info, plugin, mmvad))
        {
            ctx->is_hooked = true;
            return;
        }

        if (auto dll_meta = create_dll_meta(drakvuf, info, plugin, mmvad); dll_meta)
        {
            if (!join_shared_image(drakvuf, plugin, dll_meta, proc_data.pid))
                perform_hooking(drakvuf, info, plugin, dll_meta);
            ctx->is_hooked = dll_meta->v.is_hooked;
        }
    }
}

// The VAD at the address the kernel mapped the program to: a file whose path is
// the end of the program's can be mapped below it before the process runs
static std::optional<mmvad_info_t> find_main_image(drakvuf_t drakvuf, addr_t eprocess)
{
    addr_t rva = 0, base = 0;
    if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_EPROCESS", "SectionBaseAddress", &rva))
        return {};
    {
        auto vmi = vmi_lock_guard(drakvuf);
        if (VMI_SUCCESS != vmi_read_addr_va(vmi, eprocess + rva, 0, &base) || !base)
            return {};
    }
    return get_module_mmvad(drakvuf, eprocess, base);
}

/*
 * The process's own image. Nothing maps it with a system call this plugin
 * sees -- the kernel does when it creates the process -- so it is looked for,
 * until found and again when a list has grown, after ntdll: one image is hooked
 * at a time. Hook-list entries can only name a function of an EXE by offset,
 * which is what a list written for one sample does (the functions located in it
 * before the run).
 */
static void try_hook_main_image(drakvuf_t drakvuf, drakvuf_trap_info_t* info, userhook* plugin)
{
    constexpr unsigned int max_lookups = 20;

    auto proc_data = get_proc_data(drakvuf, info);
    if (plugin->is_stopping())
        return;

    auto ntdll = plugin->proc_ntdll.find(proc_data.pid);
    if (ntdll == plugin->proc_ntdll.end() || (ntdll->second.mmvad && !ntdll->second.is_hooked))
        return;

    auto& state = plugin->proc_main_image[proc_data.pid];
    if (state.eprocess != proc_data.base_addr || state.lists != plugin->lists_generation)
        state = { proc_data.base_addr, 0, plugin->lists_generation };
    if (state.lookups >= max_lookups)
        return;

    auto mmvad = find_main_image(drakvuf, proc_data.base_addr);
    if (!mmvad)
    {
        state.lookups++;
        return;
    }
    state.lookups = max_lookups;

    if (is_already_hooked(drakvuf, info, plugin, &*mmvad))
        return;

    if (auto dll_meta = create_dll_meta(drakvuf, info, plugin, &*mmvad); dll_meta)
        if (!join_shared_image(drakvuf, plugin, dll_meta, proc_data.pid))
            perform_hooking(drakvuf, info, plugin, dll_meta);
}

/*
 * The "when:" targets of the calling process whose code has arrived since
 * they were last looked at. Called where the process is seen changing its
 * memory -- a view mapped, a protection changed, both of which a packer's
 * stub does between unpacking and running what it unpacked -- and costs a look
 * at each hooked DLL of the process. A target whose code never comes, or comes
 * on a page that is not executable yet, waits on.
 */
static void place_waiting_targets(drakvuf_t drakvuf, drakvuf_trap_info_t* info, userhook* plugin)
{
    auto proc_data = get_proc_data(drakvuf, info);
    auto dlls = plugin->loaded_dlls.find(proc_data.pid);
    if (dlls == plugin->loaded_dlls.end() || plugin->is_stopping())
        return;

    for (auto& dll : dlls->second)
    {
        if (!dll.v.is_hooked || !dll.has_waiting)
            continue;

        auto vmi = vmi_lock_guard(drakvuf);
        dll.has_waiting = false;
        for (auto& target : dll.targets)
        {
            if (target.state != HOOK_WAITING)
                continue;

            target.pid = proc_data.pid;
            if (code_is_there(vmi, info->regs->cr3, target)
                && make_trap(vmi, drakvuf, info->regs->cr3, &target, target.target_addr))
            {
                target.state = HOOK_OK;
                PRINT_DEBUG("[USERHOOK] Hook %s at 0x%llx: its code is there now\n",
                    target.target_name.c_str(), (unsigned long long)target.target_addr);
                notify_placed(drakvuf, plugin, dll, target);
            }
            else
                dll.has_waiting = true;
        }
    }
}

/**
 * This is used in order to observe when SysWOW64 process is loading a new DLL.
 * If the DLL is interesting, we perform further investigation and try to equip user mode hooks.
 */
static event_response_t protect_virtual_memory_hook_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<userhook>(info);
    std::unique_lock<std::shared_mutex> lock(plugin->dlls_mtx);
    auto params = get_trap_params<protect_virtual_memory_result_t>(info);

    if (!params->verify_result_call_params(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    auto ret = hook_dll(drakvuf, info, params->base_address, plugin);

    if (!plugin->is_injection_in_progress(drakvuf, info))
    {
        // The protection is changed: what was unpacked may be executable now
        place_waiting_targets(drakvuf, info, plugin);
        plugin->destroy_trap(info->trap);
    }

    return ret;
}

static event_response_t protect_virtual_memory_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<userhook>(info);
    std::unique_lock<std::shared_mutex> lock(plugin->dlls_mtx);
    auto dll_meta = get_pending_dll(drakvuf, info, plugin);
    if (dll_meta)
    {
        auto ret = perform_hooking(drakvuf, info, plugin, dll_meta);
        // Done: the call it was done in still has its own DLL. With injection
        // the registers are the call's again only after this callback.
        if (plugin->injection_mode || !dll_meta->v.is_hooked)
            return ret;
    }

    try_hook_ntdll(drakvuf, info, plugin);

    if (plugin->is_injection_in_progress(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    try_hook_main_image(drakvuf, info, plugin);

    if (plugin->is_injection_in_progress(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    place_waiting_targets(drakvuf, info, plugin);

    // IN HANDLE ProcessHandle
    uint64_t process_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    // IN OUT PVOID *BaseAddress
    addr_t base_address_ptr = drakvuf_get_function_argument(drakvuf, info, 2);

    if (process_handle != ~0ULL)
        return VMI_EVENT_RESPONSE_NONE;

    addr_t base_address;
    if (VMI_SUCCESS != read_addr(drakvuf, info, base_address_ptr, &base_address))
        return VMI_EVENT_RESPONSE_NONE;

    if (plugin->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    /* We have to finish handling NtProtectVirtualMemory on return to avoid
     * possible injection collision with "try_hook_ntdll" function
     * from the beginning of the function.
     * If some system dll, e.g. "ntdll.dll", been processed then state injection
     * been used to restore pre-injection state. Thus preventing "hook_dll"
     * function from other injections.
     */
    auto trap = plugin->register_trap<protect_virtual_memory_result_t>(
            info,
            protect_virtual_memory_hook_ret_cb,
            breakpoint_by_pid_searcher(),
            "NtProtectVirtualMemory ret");
    if (!trap)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = get_trap_params<protect_virtual_memory_result_t>(trap);
    if (!params)
        return VMI_EVENT_RESPONSE_NONE;

    params->set_result_call_params(info);

    params->base_address = base_address;

    return VMI_EVENT_RESPONSE_NONE;
}

/**
 * This is used in order to observe when 64 bit process is loading a new DLL.
 * If the DLL is interesting, we perform further investigation and try to equip user mode hooks.
 */
static event_response_t map_view_of_section_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<userhook>(info);
    std::unique_lock<std::shared_mutex> lock(plugin->dlls_mtx);
    auto params = get_trap_params<map_view_of_section_result_t>(info);

    if (!params->verify_result_call_params(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    addr_t base_address;
    if (VMI_SUCCESS != read_addr(drakvuf, info, params->base_address_ptr, &base_address))
    {
        plugin->destroy_trap(info->trap);
        return VMI_EVENT_RESPONSE_NONE;
    }

    auto ret = hook_dll(drakvuf, info, base_address, plugin);

    if (!plugin->is_injection_in_progress(drakvuf, info))
        plugin->destroy_trap(info->trap);

    return ret;
}

static event_response_t map_view_of_section_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<userhook>(info);
    std::unique_lock<std::shared_mutex> lock(plugin->dlls_mtx);
    auto dll_meta = get_pending_dll(drakvuf, info, plugin);
    if (dll_meta)
    {
        auto ret = perform_hooking(drakvuf, info, plugin, dll_meta);
        // Done: the call it was done in still has its own DLL. With injection
        // the registers are the call's again only after this callback.
        if (plugin->injection_mode || !dll_meta->v.is_hooked)
            return ret;
    }

    try_hook_ntdll(drakvuf, info, plugin);

    if (plugin->is_injection_in_progress(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    try_hook_main_image(drakvuf, info, plugin);

    if (plugin->is_injection_in_progress(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    place_waiting_targets(drakvuf, info, plugin);

    if (plugin->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    // IN HANDLE SectionHandle
    addr_t section_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    // IN HANDLE ProcessHandle
    addr_t process_handle = drakvuf_get_function_argument(drakvuf, info, 2);
    // IN OUT PVOID *BaseAddress
    addr_t base_address_ptr = drakvuf_get_function_argument(drakvuf, info, 3);

    auto trap = plugin->register_trap<map_view_of_section_result_t>(
            info,
            map_view_of_section_ret_cb,
            breakpoint_by_pid_searcher(),
            "NtMapViewOfSection ret");
    if (!trap)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = get_trap_params<map_view_of_section_result_t>(trap);
    if (!params)
        return VMI_EVENT_RESPONSE_NONE;

    params->set_result_call_params(info);

    params->section_handle = section_handle;
    params->process_handle = process_handle;
    params->base_address_ptr = base_address_ptr;

    return VMI_EVENT_RESPONSE_NONE;
}

/**
 * Observe process exit and remove all user mode hooks
 */
static event_response_t clean_process_address_space_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<userhook>(info);
    std::unique_lock<std::shared_mutex> lock(plugin->dlls_mtx);

    addr_t cleaned_process_base = drakvuf_get_function_argument(drakvuf, info, 1);

    // Not by the PID in the EPROCESS: a guest kernel can write another process's
    // there, and that one's hooks would go
    for (auto process = plugin->loaded_dlls.begin(); process != plugin->loaded_dlls.end(); )
    {
        auto& dlls = process->second;
        for (auto dll = dlls.begin(); dll != dlls.end(); )
        {
            if (dll->eprocess != cleaned_process_base)
            {
                ++dll;
                continue;
            }

            release_dll(drakvuf, plugin, *dll);
            dll = dlls.erase(dll);
        }

        process = dlls.empty() ? plugin->loaded_dlls.erase(process) : std::next(process);
    }

    plugin->full.erase(cleaned_process_base);
    auto forget = [cleaned_process_base](auto& states)
    {
        for (auto it = states.begin(); it != states.end(); )
            it = it->second.eprocess == cleaned_process_base ? states.erase(it) : std::next(it);
    };
    forget(plugin->proc_ntdll);
    forget(plugin->proc_main_image);

    return VMI_EVENT_RESPONSE_NONE;
}

// A hook in place on the physical page of pa
static bool is_on_page(const hook_target_entry_t& hook, addr_t pa)
{
    return hook.state == HOOK_OK && hook.trap && hook.trap->breakpoint.addr >> 12 == pa >> 12;
}

static event_response_t copy_on_write_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<userhook>(info);
    std::unique_lock<std::shared_mutex> lock(plugin->dlls_mtx);
    auto params = get_trap_params<copy_on_write_result_t>(info);

    if (!params->verify_result_call_params(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    plugin->destroy_trap(info->trap);

    if (plugin->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    auto vmi = vmi_lock_guard(drakvuf);

    // sometimes the physical address was incorrectly cached in this moment, so we need to flush it
    vmi_v2pcache_flush(vmi, info->regs->cr3);
    addr_t pa;

    if (vmi_pagetable_lookup(vmi, info->regs->cr3, params->vaddr, &pa) != VMI_SUCCESS)
    {
        PRINT_DEBUG("[USERHOOK] failed to get pa\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    if (params->old_cow_pa == pa)
    {
        PRINT_DEBUG("[USERHOOK] PA after CoW remained the same, wtf? Nothing to do here...\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    auto process = plugin->loaded_dlls.find(params->pid);
    if (process == plugin->loaded_dlls.end())
        return VMI_EVENT_RESPONSE_NONE;

    for (auto& dll : process->second)
    {
        for (auto& hook : dll.targets)
        {
            if (!is_on_page(hook, params->old_cow_pa))
                continue;

            addr_t hook_va = ((params->vaddr >> 12) << 12) + (hook.trap->breakpoint.addr & 0xFFF);
            PRINT_DEBUG("adding hook at %lx\n", hook_va);

            // The page is this process's own now, the shared breakpoint stays for the others
            if (!hook.shared)
                drakvuf_remove_trap(drakvuf, hook.trap, wrap_delete);
            hook.state = HOOK_FAILED;
            hook.trap = nullptr;
            hook.shared = false;
            hook.pid = params->pid;

            // Not HOOK_OK, it would be left in place when the process and its targets are gone
            if (make_trap(vmi, drakvuf, info->regs->cr3, &hook, hook_va))
                hook.state = HOOK_OK;
        }
    }

    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t copy_on_write_handler(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<userhook>(info);
    std::unique_lock<std::shared_mutex> lock(plugin->dlls_mtx);

    if (plugin->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    addr_t vaddr = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t pte = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t pa;

    proc_data_t proc_data = get_proc_data(drakvuf, info);

    {
        auto vmi = vmi_lock_guard(drakvuf);

        if (vmi_pagetable_lookup(vmi, info->regs->cr3, vaddr, &pa) != VMI_SUCCESS)
        {
            PRINT_DEBUG("[USERHOOK] failed to get pa");
            return VMI_EVENT_RESPONSE_NONE;
        }
    }

    size_t hooks = 0;
    if (auto process = plugin->loaded_dlls.find(proc_data.pid); process != plugin->loaded_dlls.end())
        for (const auto& dll : process->second)
            hooks += std::count_if(dll.targets.begin(), dll.targets.end(), [pa](const hook_target_entry_t& hook)
        {
            return is_on_page(hook, pa);
        });

    PRINT_DEBUG("[USERHOOK] copy on write called: vaddr: %llx pte: %llx, pid: %d, cr3: %llx\n", (unsigned long long)vaddr, (unsigned long long)pte, proc_data.pid, (unsigned long long)info->regs->cr3);
    PRINT_DEBUG("[USERHOOK] old CoW PA: %llx\n", (unsigned long long)pa);

    if (hooks)
    {
        PRINT_DEBUG("USERHOOK] Found %zu hooks on CoW page, registering return trap\n", hooks);

        auto trap = plugin->register_trap<copy_on_write_result_t>(
                info,
                copy_on_write_ret_cb,
                breakpoint_by_pid_searcher());
        if (!trap)
            return VMI_EVENT_RESPONSE_NONE;

        auto params = get_trap_params<copy_on_write_result_t>(trap);

        params->set_result_call_params(info);

        params->pid = proc_data.pid;
        params->vaddr = vaddr;
        params->pte = pte;
        params->old_cow_pa = pa;
    }

    return VMI_EVENT_RESPONSE_NONE;
}


void userhook::request_usermode_hook(drakvuf_t drakvuf, const dll_view_t* dll, const plugin_target_config_entry_t* target, callback_t callback, void* extra, bool mt_safe)
{
    dll_t* p_dll = reinterpret_cast<dll_t*>(const_cast<dll_view_t*>(dll));

    if (target->type == HOOK_BY_NAME)
        p_dll->targets.emplace_back(target->function_name, target->clsid, target->no_retval, callback, target->argument_printers, extra);
    else // HOOK_BY_OFFSET
        p_dll->targets.emplace_back(target->function_name, target->clsid, target->offset, target->no_retval, callback, target->argument_printers, extra);
    p_dll->targets.back().mt_safe = mt_safe;
    p_dll->targets.back().abi = target->abi;
    p_dll->targets.back().expect = target->expect;
}

void userhook::register_plugin(drakvuf_t drakvuf, usermode_cb_registration reg)
{
    this->plugins.push_back(reg);
}

bool userhook::is_supported(drakvuf_t drakvuf)
{
    {
        // Lock vmi.
        auto vmi = vmi_lock_guard(drakvuf);
        win_build_info_t build;
        if (vmi_get_windows_build_info(vmi, &build) &&
            VMI_OS_WINDOWS_10 == build.version &&
            15063 >= build.buildnumber)
        {
            PRINT_DEBUG("[USERHOOK] Usermode hooking is not yet supported on this operating system.\n");
            return false;
        }
    } // Unlock vmi.

    page_mode_t pm = drakvuf_get_page_mode(drakvuf);
    if (!g_injection_mode_enabled && pm != VMI_PM_IA32E)
    {
        PRINT_DEBUG("[USERHOOK] Usermode hooking is not yet supported on this architecture/bitness.\n");
        return false;
    }

    return true;
}

userhook::userhook(drakvuf_t drakvuf, bool injection_mode_enabled): pluginex(drakvuf, OUTPUT_DEFAULT), injection_mode(injection_mode_enabled)
{
    // Shared by the plugins hooking user mode, its traps and the ones its callbacks add count for libusermode
    trap_owner_scope owner("libusermode");

    if (!is_supported(drakvuf))
        throw -1;

    if (!drakvuf_get_kernel_struct_members_array_rva(drakvuf, offset_names, __OFFSET_MAX, offsets.data()))
    {
        PRINT_DEBUG("[USERHOOK] Failed to get kernel struct member offsets\n");
        if (!this->injection_mode)
            throw -1;
    }

    this->copy_virt_mem_va =
        drakvuf_kernel_symbol_to_va(drakvuf, "MmCopyVirtualMemory");

    breakpoint_in_system_process_searcher bp;
    if (!register_trap<call_result_t>(nullptr, protect_virtual_memory_hook_cb, bp.for_syscall_name("NtProtectVirtualMemory"), nullptr, UNLIMITED_TTL) ||
        !register_trap<call_result_t>(nullptr, map_view_of_section_hook_cb, bp.for_syscall_name("NtMapViewOfSection"), nullptr, UNLIMITED_TTL) ||
        !register_trap(nullptr, clean_process_address_space_hook_cb, bp.for_syscall_name("MmCleanProcessAddressSpace"), nullptr, UNLIMITED_TTL) ||
        !register_trap(nullptr, copy_on_write_handler, bp.for_syscall_name("MiCopyOnWrite"), nullptr, UNLIMITED_TTL))
        throw -1;

    if (!this->injection_mode)
    {
        bool const is64bit = (drakvuf_get_page_mode(drakvuf) == VMI_PM_IA32E);
        const char* exception_handler = is64bit ? "KiSystemServiceHandler" : "ExecuteHandler";

        if (!register_trap(nullptr, system_service_handler_hook_cb, bp.for_syscall_name(exception_handler), nullptr, UNLIMITED_TTL))
            throw -1;
    }
}

userhook::~userhook()
{
    std::unique_lock<std::shared_mutex> lock(this->dlls_mtx);
    for (auto& it : this->loaded_dlls)
    {
        for (auto& loaded_dll : it.second)
        {
            for (auto& target : loaded_dll.targets)
            {
                if (target.state == HOOK_OK && !target.shared)
                {
                    drakvuf_remove_trap(this->drakvuf, target.trap, wrap_delete);
                }
            }
        }
    }

    for (auto& [key, image] : this->shared_images)
        for (auto& hook : image.hooks)
        {
            auto data = hook.release();
            drakvuf_remove_trap(this->drakvuf, data->trap, free_shared_trap);
        }
    this->shared_images.clear();

    for (auto trap : running_traps)
        rh_data_t::free_trap(trap);
    running_traps.clear();
}

void userhook::increment_injection_in_progress_count(const proc_data_t& proc_data)
{
    if (injection_mode)
    {
        ++this->injection_in_progress;
    }
    else
    {
        pf_in_progress.insert(std::make_pair(proc_data.pid, proc_data.tid));
    }
}

void userhook::decrement_injection_in_progress_count(const proc_data_t& proc_data)
{
    if (injection_mode)
    {
        if (injection_in_progress > 0) --injection_in_progress;
    }
    else
    {
        pf_in_progress.erase(std::make_pair(proc_data.pid, proc_data.tid));
    }
}

bool userhook::is_injection_in_progress(drakvuf_t drakvuf, drakvuf_trap_info_t* info) const
{
    if (injection_mode)
    {
        return drakvuf_lookup_injection(drakvuf, info);
    }
    else
    {
        auto proc_data = get_proc_data(drakvuf, info);
        return pf_in_progress.find(std::make_pair(proc_data.pid, proc_data.tid)) != pf_in_progress.end();
    }
}


bool userhook::no_injection_in_progress() const
{
    return injection_in_progress == 0 && pf_in_progress.empty();
}

bool userhook::stop_impl()
{
    return this->no_injection_in_progress() && pluginex::stop_impl();
}

void drakvuf_register_usermode_callback(drakvuf_t drakvuf, usermode_cb_registration* reg)
{
    userhook::get_instance(drakvuf).register_plugin(drakvuf, *reg);
}

bool drakvuf_request_usermode_hook(drakvuf_t drakvuf, const dll_view_t* dll, const plugin_target_config_entry_t* target, callback_t callback, void* extra, bool mt_safe)
{
    userhook::get_instance(drakvuf).request_usermode_hook(drakvuf, dll, target, callback, extra, mt_safe);
    return true;
}

bool drakvuf_stop_userhooks(drakvuf_t drakvuf)
{
    return !userhook::is_supported(drakvuf) || userhook::get_instance(drakvuf).stop();
}

void drakvuf_load_dll_hook_config(drakvuf_t drakvuf, const char* dll_hooks_list_path, bool print_no_addr, const hook_filter_t& hook_filter, wanted_hooks_t& wanted_hooks)
{
    PrinterConfig config{};
    config.print_no_addr = print_no_addr;

    if (!dll_hooks_list_path)
    {
        const auto log_and_stack = HookActions::empty().set_log().set_stack();
        // if the DLL hook list was not provided, we provide some simple defaults
        std::vector<std::unique_ptr<ArgumentPrinter>> arg_vec1;
        arg_vec1.push_back(std::make_unique<ArgumentPrinter>("wVersionRequired", config));
        arg_vec1.push_back(std::make_unique<ArgumentPrinter>("lpWSAData", config));
        plugin_target_config_entry_t e1("ws2_32.dll", "WSAStartup", log_and_stack, std::move(arg_vec1));

        std::vector<std::unique_ptr<ArgumentPrinter>> arg_vec2;
        arg_vec2.push_back(std::make_unique<ArgumentPrinter>("ExitCode", config));
        arg_vec2.push_back(std::make_unique<ArgumentPrinter>("Unknown", config));
        plugin_target_config_entry_t e2("ntdll.dll", "RtlExitUserProcess", log_and_stack, std::move(arg_vec2));

        if (!hook_filter(e1)) wanted_hooks.add_hook(std::move(e1));
        if (!hook_filter(e2)) wanted_hooks.add_hook(std::move(e2));
        return;
    }

    std::ifstream ifs(dll_hooks_list_path, std::ifstream::in);

    if (!ifs)
    {
        throw std::runtime_error{"Cannnot open DLL hook file"};
    }

    std::string line;
    for (size_t line_no = 1; std::getline(ifs, line); line_no++)
    {
        if (line.empty() || line[0] == '#')
            continue;

        try
        {
            std::stringstream ss(line);
            auto e = parse_entry(ss, config);
            if (!hook_filter(e)) wanted_hooks.add_hook(std::move(e));
        }
        catch (const std::runtime_error& exc)
        {
            std::stringstream ss;
            ss << "Invalid entry on line " << line_no << ": " << exc.what();

            // Rethrow exception
            throw std::runtime_error{ss.str()};
        }
    }
}

bool drakvuf_are_userhooks_supported(drakvuf_t drakvuf)
{
    return userhook::is_supported(drakvuf);
}

void wanted_hooks_t::visit_hooks_for(const std::string& dll_name, std::function<void(const plugin_target_config_entry_t&)>&& visitor) const
{
    for (const auto& [pattern, wanted_hooks] : hooks)
    {
        if (is_dll_name_matched(dll_name, pattern))
        {
            std::for_each(std::begin(wanted_hooks), std::end(wanted_hooks), visitor);
        }
    }
}
