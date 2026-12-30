#include <algorithm>
#include <cinttypes>
#include <cstdio>

#include <libdrakvuf/libdrakvuf.h>

#include "libmon.h"
#include "plugins/output_format.h"
#include "plugins/helpers/vmi_lock_guard.h"
#include "libusermode/printers/printers.hpp"

// How many times to retry a hook whose page was cold before writing it off.
// An attempt walks the VMA list and page tables, of other processes too: the
// budgets below bound that per tick, this one per hook.
static constexpr unsigned DEFERRED_MAX_ATTEMPTS = 1000;

// Deferred hooks retried per CR3 tick and per hook hit. The tick is every
// context switch and stalls all vCPUs while it runs, so it works through a
// long list in turns rather than all of it each time.
static constexpr unsigned DEFERRED_TICK_BUDGET = 64;
static constexpr unsigned DEFERRED_HIT_BUDGET = 16;

// How often the retries look up symbols of a process whose symbol table could
// not be read: that reads the whole table.
static constexpr gint64 RESOLVE_INTERVAL_US = 50 * 1000;

// How often all hooks of a process that made hooked code writable are looked
// after at its calls: a page walk for each of its few hundred. For what the
// page faults do not show (follow_copied_pages).
static constexpr gint64 COPIED_PAGES_INTERVAL_US = 100 * 1000;

// The hooks of one process and of all together, placed and waiting. The lists
// have a few hundred entries for a process, so these are only reached by one
// that makes its libraries up, or that forks without end. One takes about 150
// bytes.
static constexpr size_t MAX_HOOKS_PER_PROCESS = 2048;
static constexpr size_t MAX_HOOKS = 262144;

// The libraries whose symbols are remembered. A process can map any number of
// files with a build ID of their own: past this the cache is started over.
static constexpr size_t MAX_SYMBOL_TABLES = 4096;

// resolve_symbols(): the library doesn't define the symbol
static constexpr addr_t SYMBOL_ABSENT = ~(addr_t)0;

// Aux vector entry with the address of the executable's program headers
static constexpr uint64_t AUXV_AT_PHDR = 3;

// A read fault on a file brings in the pages around it too (fault_around_bytes,
// 64 KiB by default), so a fault this near a cold hook may have brought its page
static constexpr addr_t FAULT_AROUND = 0x10000;

static addr_t page_of(addr_t va)
{
    return va & ~(addr_t)(VMI_PS_4KB - 1);
}

/*
 * The guest changes page tables under us: a fork makes the stack copy-on-write,
 * and the kernel moves pages. A translation cached by an earlier event can then
 * point at a frame the process no longer uses, and reading [rsp] or an argument
 * through it returns old data. Drop the process's translations before reading
 * its memory, in the vCPU's reader instance, which the arguments are read
 * through, and in the main one, which place_hook() translates through.
 */
static void flush_translations(drakvuf_t drakvuf, addr_t dtb)
{
    {
        vmi_reader_guard vmi(drakvuf);
        vmi_v2pcache_flush(vmi, dtb);
    }
    vmi_lock_guard vmi(drakvuf);
    vmi_v2pcache_flush(vmi, dtb);
}

libmon::libmon(drakvuf_t drakvuf, const libmon_config* c, output_format_t output)
    : pluginex(drakvuf, output)
    , returns(*this, "libmon", return_tracker_mode::user, "libmon return",
          [this](drakvuf_t drakvuf_, drakvuf_trap_info_t* info, pending_call& call)
{
    flush_translations(drakvuf_, info->regs->cr3);
    this->print_call(drakvuf_, info, *call.config, *call.so_path, call.ret_addr, call.arguments, info->regs->rax);
},
// On several vCPU threads at once, unlike the other callbacks of libmon,
// which are serialized because they share its state (`libs`, the hooks). This
// one reads the call's own payload and its hook's entry, in `wanted_hooks` or
// one of `added_hooks`, none of which changes once hooks point into it:
// print_call must not go back to resolve_module, or anything else that reads
// `libs`, while this is true.
true,
[this](drakvuf_t drakvuf_, drakvuf_trap_info_t* info, pending_call& call)
{
    this->print_lost_call(drakvuf_, info, call);
})
    , no_retval(c->no_retval)
{
    this->print_no_addr = c->print_no_addr;
    load_so_hook_config(c->so_hooks_list, c->print_no_addr, this->wanted_hooks);
    this->list_tail.start(c->so_hooks_list);

    if (this->wanted_hooks.empty())
    {
        PRINT_DEBUG("[LIBMON] No usable hooks configured, pass --so-hooks-list\n");
        throw -1;
    }

    this->rendezvous = std::make_unique<dl_rendezvous>(drakvuf);

    this->rendezvous->set_callbacks(
        [this](drakvuf_t d, drakvuf_trap_info_t* i, const so_view_t& so)
    {
        this->on_so_discovered(d, i, so);
    },
        [this](drakvuf_t d, drakvuf_trap_info_t* i, const so_view_t& so)
    {
        this->on_so_removed(d, i, so);
    });

    this->rendezvous->set_process_reset_callback([this](vmi_pid_t pid, bool mapped)
    {
        this->on_process_reset(pid, mapped);
    });

    this->rendezvous->set_executable_callback(
        [this](drakvuf_t d, drakvuf_trap_info_t* i, vmi_pid_t pid, addr_t proc_base, addr_t dtb,
            const std::string& path)
    {
        this->on_executable(d, i, pid, proc_base, dtb, path);
    });

    this->rendezvous->set_fork_callback(
        [this](drakvuf_t d, drakvuf_trap_info_t* i, vmi_pid_t parent, vmi_pid_t child, addr_t proc_base,
            addr_t dtb)
    {
        this->on_fork(d, i, parent, child, proc_base, dtb);
    });

    // Surface give-up reasons as ordinary events. They would otherwise only
    // exist as PRINT_DEBUG, which a release build discards, leaving "armed
    // nothing" and "guest did nothing" looking identical.
    this->rendezvous->set_status_callback([this](vmi_pid_t pid, const char* reason)
    {
        this->print_not_tracked(pid, reason);
    });

    this->mprotect_hook = createSyscallHook("do_mprotect_pkey", &libmon::mprotect_cb);
    if (!this->mprotect_hook)
        PRINT_DEBUG("[LIBMON] do_mprotect_pkey not hookable: hooks on pages a process copies are lost unsaid\n");

    if (drakvuf_get_kernel_struct_member_rva(drakvuf, "task_struct", "mm", &this->task_mm))
        this->remote_write_hook = createSyscallHook("__access_remote_vm", &libmon::remote_write_cb);
    if (!this->remote_write_hook)
        fmt::print(m_output_format, "libmon", drakvuf, nullptr,
            keyval("Event", fmt::Rstr("not_tracked")),
            keyval("Reason", fmt::Qstr(std::string("__access_remote_vm is not in the kernel profile: a process whose library code is written by ptrace or"
                        " through /proc/PID/mem loses the hooks on it, and nothing says so")))
        );

    // Last, with the callbacks in place, since this reports the libraries those
    // processes already have. It has to happen at all because an injected
    // sample is one of them: main.cpp runs inject_cmd() before start_plugins(),
    // so the sample's exec is over before the hook above exists.
    this->rendezvous->adopt_running_processes(drakvuf);
}

bool libmon::stop_impl()
{
    // Threads that wait in a call to the end of the trace
    this->returns.forget_all();

    if (!this->stats_logged)
    {
        this->stats_logged = true;
        this->rendezvous->report_dormant();

        // PRINT_DEBUG compiles to nothing in a release build, which would
        // leave this set and never read.
        [[maybe_unused]] auto s = this->rendezvous->stats();
        PRINT_DEBUG("[LIBMON] arming: %lu exec(s) + %lu adopted at startup,"
            " %lu armed (%lu from a known ld.so layout),"
            " %lu gave up, %lu tick(s) on %s, tick installed %.3f s\n",
            s.execs, s.adopted, s.armed, s.fast_armed, s.gave_up, s.ticks,
            s.used_cr3 ? "CR3 writes" : "page faults",
            s.installed_ns / 1e9);
        PRINT_DEBUG("[LIBMON] ld.so: %lu build(s) known (%lu at startup), %lu layout mismatch(es)\n",
            s.builds, s.bootstrapped, s.mismatches);
#ifdef DRAKVUF_DEBUG
        this->print_return_pages();
#endif
    }

    return pluginex::stop_impl();
}

std::optional<std::string> libmon::resolve_module(vmi_pid_t pid, addr_t addr) const
{
    auto proc = this->libs.find(pid);
    if (proc == this->libs.end())
        return std::nullopt;

    return resolve_module_in(*proc->second.loaded, addr);
}

#ifdef DRAKVUF_DEBUG
void libmon::count_return_page(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t ret_addr, bool transient)
{
    addr_t pa = 0;
    {
        vmi_reader_guard vmi(drakvuf);
        if (VMI_SUCCESS != vmi_pagetable_lookup(vmi, info->regs->cr3, ret_addr, &pa))
            return;
    }

    auto [page, added] = this->return_pages.try_emplace(pa >> 12);
    if (added)
    {
        vmi_pid_t pid = info->proc_data.pid;
        std::string where = "anonymous";
        auto proc = this->libs.find(pid);
        if (auto module = this->resolve_module(pid, ret_addr))
            where = *module;
        else if (proc != this->libs.end() && ret_addr >= proc->second.exe_start && ret_addr < proc->second.exe_end)
            where = "executable";

        const char* name = info->proc_data.name;
        page->second = return_page{ pid, ret_addr, where + " (" + (name ? name : "?") + ")", transient, 0 };
    }
    page->second.calls++;
}

// On stderr with the trap statistics, which name the same pages
void libmon::print_return_pages() const
{
    std::vector<std::pair<addr_t, const return_page*>> pages;
    for (const auto& [page, info] : this->return_pages)
        pages.emplace_back(page, &info);
    std::sort(pages.begin(), pages.end(), [](const auto& a, const auto& b)
    {
        return a.second->calls > b.second->calls;
    });

    size_t transient = std::count_if(pages.begin(), pages.end(), [](const auto& page)
    {
        return page.second->transient;
    });
    fprintf(stderr, "[TRAP-STATS] libmon return pages: %zu, %zu of them transient (outside mapped files)\n",
        pages.size(), transient);
    fprintf(stderr, "[TRAP-STATS] %-16s %10s %-9s %7s %-18s  %s\n", "page", "calls", "transient", "pid", "address", "in");
    for (size_t i = 0; i < pages.size(); i++)
    {
        const auto& [page, info] = pages[i];
        fprintf(stderr, "[TRAP-STATS] 0x%-14" PRIx64 " %10" PRIu64 " %-9s %7d 0x%-16" PRIx64 "  %s\n",
            (uint64_t)(page << 12), info->calls, info->transient ? "yes" : "no", info->pid,
            (uint64_t)info->va, info->where.c_str());
    }
}
#endif

bool libmon::in_mapped_file(vmi_pid_t pid, addr_t addr) const
{
    auto proc = this->libs.find(pid);
    if (proc == this->libs.end())
        return false;

    if (addr >= proc->second.exe_start && addr < proc->second.exe_end)
        return true;

    return resolve_module_in(*proc->second.loaded, addr).has_value();
}

void libmon::print_not_tracked(vmi_pid_t pid, const char* reason) const
{
    fmt::print(m_output_format, "libmon", this->drakvuf, nullptr,
        keyval("Event", fmt::Rstr("not_tracked")),
        keyval("PID", fmt::Nval(pid)),
        keyval("Reason", fmt::Qstr(std::string(reason)))
    );
}

size_t libmon::hooks_of(vmi_pid_t pid) const
{
    size_t count = 0;
    for (auto it = this->hooked_keys.lower_bound({ pid, 0 }); it != this->hooked_keys.end() && it->first == pid; ++it)
        count++;
    for (const auto* waiting : { &this->deferred, &this->cold })
        if (auto it = waiting->find(pid); it != waiting->end())
            count += it->second.size();
    return count;
}

bool libmon::room_for_hooks(vmi_pid_t pid, size_t count) const
{
    size_t total = this->hooked_keys.size();
    for (const auto* waiting : { &this->deferred, &this->cold })
        for (const auto& [other, hooks] : *waiting)
            total += hooks.size();
    return total + count <= MAX_HOOKS && this->hooks_of(pid) + count <= MAX_HOOKS_PER_PROCESS;
}

std::string libmon::read_build_id(drakvuf_t drakvuf, addr_t proc_base, addr_t so_base)
{
    uint8_t id[64];
    size_t length = drakvuf_get_module_build_id(drakvuf, proc_base, so_base, id, sizeof(id));

    std::string hex;
    hex.reserve(length * 2);
    for (size_t i = 0; i < length; i++)
    {
        char byte[3];
        snprintf(byte, sizeof(byte), "%02x", id[i]);
        hex += byte;
    }
    return hex;
}

std::vector<addr_t> libmon::resolve_symbols(drakvuf_t drakvuf, addr_t proc_base, addr_t dtb, addr_t so_base,
    const std::string& build_id, const std::vector<const plugin_target_config_entry_t*>& entries)
{
    std::vector<addr_t> vas(entries.size(), 0);
    std::vector<size_t> lookup;

    // The ID is read from memory the process can write, and one it made up
    // would say what the real library defines for everybody else. The page the
    // headers are on is the page cache's, one for a file whoever maps it.
    std::pair<std::string, addr_t> file{ build_id, 0 };
    if (!build_id.empty())
    {
        vmi_lock_guard vmi(drakvuf);
        if (VMI_SUCCESS != vmi_pagetable_lookup(vmi, dtb, so_base, &file.second))
            file.first.clear();
    }
    auto known = file.first.empty() ? this->symbol_offsets.end() : this->symbol_offsets.find(file);

    for (size_t i = 0; i < entries.size(); i++)
    {
        if (entries[i]->type == HOOK_BY_OFFSET)
        {
            vas[i] = so_base + entries[i]->offset;
            continue;
        }

        if (known != this->symbol_offsets.end())
        {
            auto offset = known->second.find(entries[i]);
            if (offset != known->second.end())
            {
                vas[i] = offset->second ? so_base + offset->second : SYMBOL_ABSENT;
                continue;
            }
        }

        lookup.push_back(i);
    }

    if (lookup.empty())
        return vas;

    // Resolve against this .so's own .dynsym, using the load address the
    // dynamic linker reported in link_map.l_addr. Looking the library up by
    // name instead would go through the VMA list, which no longer exists in
    // its old form on Linux 6.1 and newer.
    std::vector<const char*> names;
    names.reserve(lookup.size());
    for (size_t i : lookup)
        names.push_back(entries[i]->function_name.c_str());

    std::vector<addr_t> found(lookup.size(), 0);
    bool complete = drakvuf_exportsyms_to_va_at_base(drakvuf, proc_base, so_base,
            names.data(), names.size(), found.data());

    if (this->symbol_offsets.size() >= MAX_SYMBOL_TABLES && !this->symbol_offsets.count(file))
        this->symbol_offsets.clear();

    for (size_t k = 0; k < lookup.size(); k++)
    {
        size_t i = lookup[k];
        if (found[k])
            vas[i] = found[k];
        else if (complete)
            vas[i] = SYMBOL_ABSENT;
        else
            // Not necessarily absent: we can arm before ld.so has read this
            // library's .dynsym, and an unreadable symbol table fails every
            // lookup in it at once. Retry later.
            continue;

        if (!file.first.empty())
            this->symbol_offsets[file][entries[i]] = found[k] ? found[k] - so_base : 0;
    }

    return vas;
}

void libmon::on_so_discovered(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const so_view_t& so)
{
    // Read once, here: the program headers sit in the first mapped page, which
    // ld.so has just read itself, so this is the cheapest moment to ask. A
    // failure is not fatal -- resolve_module() falls back to a size cap.
    addr_t span = drakvuf_get_module_span(drakvuf, so.proc_base, so.base);
    std::string build_id = this->read_build_id(drakvuf, so.proc_base, so.base);

    auto& proc = this->libs[so.pid];
    proc.proc_base = so.proc_base;
    proc.dtb = so.dtb;

    // The program headers sit right behind the ELF header, in the first page
    // of the executable. Asked until they are read: at exec no page of it can
    // be yet.
    if (!proc.exe_end)
    {
        addr_t phdr = drakvuf_get_auxv_value(drakvuf, so.proc_base, AUXV_AT_PHDR);
        addr_t exe_base = phdr & ~(addr_t)(VMI_PS_4KB - 1);
        addr_t exe_span = phdr ? drakvuf_get_module_span(drakvuf, so.proc_base, exe_base) : 0;
        if (exe_span)
        {
            proc.exe_start = exe_base;
            proc.exe_end = exe_base + exe_span;
        }
    }

    proc.loaded.own()[so.base] = loaded_so{ so.path, span ? so.base + span : 0, build_id };

    if (proc.hooks_full)
        return;

    std::vector<const plugin_target_config_entry_t*> entries;
    this->visit_wanted(*so.path, [&](const plugin_target_config_entry_t& entry)
    {
        entries.push_back(&entry);
    });
    if (entries.empty())
        return;

    if (!this->room_for_hooks(so.pid, entries.size()))
    {
        proc.hooks_full = true;
        this->print_not_tracked(so.pid, "too many hooks: libraries it loads from now on are not hooked");
        return;
    }

    auto vas = this->resolve_symbols(drakvuf, so.proc_base, so.dtb, so.base, build_id, entries);

    for (size_t i = 0; i < entries.size(); i++)
    {
        const auto& entry = *entries[i];
        addr_t va = vas[i];

        if (va == SYMBOL_ABSENT)
        {
            PRINT_DEBUG("[LIBMON] pid %d: %s doesn't define %s\n", so.pid, so.path->c_str(),
                entry.function_name.c_str());
            continue;
        }

        if (!va)
        {
            this->deferred[so.pid].push_back(
                deferred_hook{ &entry, so.path, so.base, so.proc_base, so.dtb, 0, 0, build_id });

            PRINT_DEBUG("[LIBMON] pid %d: deferring %s!%s, symbol table not readable yet\n",
                so.pid, entry.dll_name.c_str(), entry.function_name.c_str());
            continue;
        }

        if (!this->within_library(drakvuf, so.pid, so.proc_base, so.base, va))
        {
            PRINT_DEBUG("[LIBMON] pid %d: %s!%s at 0x%lx is not in %s, not hooked\n", so.pid,
                entry.dll_name.c_str(), entry.function_name.c_str(), va, so.path->c_str());
            continue;
        }

        if (this->place_hook(drakvuf, info, so.pid, so.dtb, entry, so.path, so.base, va))
            continue;

        // A breakpoint needs the frame, and no page table has it yet: this
        // function has never been called here. Retried from the tick, see
        // flush_deferred().
        this->deferred[so.pid].push_back(
            deferred_hook{ &entry, so.path, so.base, so.proc_base, so.dtb, va, 0, build_id });

        PRINT_DEBUG("[LIBMON] pid %d: deferring %s!%s at 0x%lx, page not resident\n", so.pid,
            entry.dll_name.c_str(), entry.function_name.c_str(), va);
    }

    // Retries are driven from the CR3 tick rather than from here, which runs
    // once per newly discovered library and would spend several of them in a
    // single event.
    if (!this->deferred.empty() && !this->cr3_hook)
        this->cr3_hook = createCr3Hook(&libmon::cr3_cb);
}

void libmon::visit_wanted(const std::string& path,
    const std::function<void(const plugin_target_config_entry_t&)>& visitor) const
{
    this->wanted_hooks.visit_hooks_for(path, visitor);
    for (const auto& added : this->added_hooks)
        added->visit_hooks_for(path, visitor);
}

void libmon::reload_hooks(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto lines = this->list_tail.new_lines();
    if (lines.empty())
        return;

    auto added = std::make_unique<wanted_so_hooks_t>();
    PrinterConfig printer_config{ this->print_no_addr, PrinterConfig::NumericFormat::HEX };
    for (const auto& line : lines)
    {
        std::stringstream ss(line);
        try
        {
            added->add_hook(parse_entry(ss, printer_config));
        }
        catch (const std::exception& e)
        {
            PRINT_DEBUG("[LIBMON] skipping malformed added entry '%s' (%s)\n", line.c_str(), e.what());
        }
    }
    if (added->empty())
        return;

    const wanted_so_hooks_t& fresh = *added;
    this->added_hooks.push_back(std::move(added));

    fmt::print(m_output_format, "libmon", drakvuf, nullptr,
        keyval("Event", fmt::Rstr("hooks_added")),
        keyval("Lines", fmt::Nval(lines.size()))
    );

    // A program the list names now may have been started before it did: what
    // is run the moment it is written is ahead of whoever reads it on the
    // host. Its functions are hooked from here on.
    for (const auto& [pid, exe] : this->executables)
    {
        std::vector<const plugin_target_config_entry_t*> entries;
        fresh.visit_hooks_for(*exe.path, [&](const plugin_target_config_entry_t& entry)
        {
            if (entry.type == HOOK_BY_OFFSET)
                entries.push_back(&entry);
        });
        if (!entries.empty())
            this->hook_executable(drakvuf, info, pid, exe, entries);
    }
}

void libmon::on_executable(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid,
    addr_t proc_base, addr_t dtb, const std::string& path)
{
    this->reload_hooks(drakvuf, info);

    this->executables.erase(pid);
    auto kept = executable_path(this->executables, path);
    if (!kept)
    {
        this->print_not_tracked(pid, "the path of its executable is too long: the executable's own hooks are not placed");
        return;
    }

    addr_t phdr = drakvuf_get_auxv_value(drakvuf, proc_base, AUXV_AT_PHDR);
    const auto& exe = this->executables[pid] = executable{ proc_base, dtb, kept, phdr & ~(addr_t)(VMI_PS_4KB - 1) };
    this->print_executable(pid, exe);

    // By offset only: an executable need not have a symbol table to resolve a
    // name in, and the ones this is for have none.
    std::vector<const plugin_target_config_entry_t*> entries;
    this->visit_wanted(path, [&](const plugin_target_config_entry_t& entry)
    {
        if (entry.type == HOOK_BY_OFFSET)
            entries.push_back(&entry);
    });
    if (!entries.empty())
        this->hook_executable(drakvuf, info, pid, exe, entries);
}

void libmon::print_executable(vmi_pid_t pid, const executable& exe, vmi_pid_t parent) const
{
    if (!exe.base)
        return;

    std::optional<fmt::Nval<vmi_pid_t>> forked_from;
    if (parent)
        forked_from = fmt::Nval(parent);
    fmt::print(m_output_format, "libmon", this->drakvuf, nullptr,
        keyval("Event", fmt::Rstr("executable")),
        keyval("PID", fmt::Nval(pid)),
        // Estr: the path is the process's to choose, as a library's is
        keyval("Path", fmt::Estr(*exe.path)),
        keyval("Base", fmt::Xval(exe.base)),
        keyval("Parent", forked_from)
    );
}

void libmon::hook_executable(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid,
    const executable& exe, const std::vector<const plugin_target_config_entry_t*>& entries)
{
    const addr_t proc_base = exe.proc_base;
    const addr_t dtb = exe.dtb;
    const auto& path = exe.path;

    // Offsets count from the page of the program headers: the one address of
    // the executable known before it has run, fixed or randomised alike, and
    // what the list's writer counted from (sandboxd/samplehooks.py).
    addr_t exe_base = exe.base;
    if (!exe_base)
    {
        this->print_not_tracked(pid, "no AT_PHDR: the executable's own hooks are not placed");
        return;
    }
    if (!this->room_for_hooks(pid, entries.size()))
    {
        this->print_not_tracked(pid, "too many hooks: the executable's own hooks are not placed");
        return;
    }

    auto& proc = this->libs[pid];
    proc.proc_base = proc_base;
    proc.dtb = dtb;
    proc.exe_base = exe_base;
    // Its extent is in headers nothing has read yet at exec; resolve_module()
    // and within_library() fall back to the cap. No build ID either: no other
    // process is asked for its pages. Not replaced when the dynamic linker
    // has since been seen to list it.
    proc.loaded.own().try_emplace(exe_base, loaded_so{ path, 0, "" });

    auto& waiting = this->cold[pid];
    for (auto entry : entries)
    {
        addr_t va = exe_base + entry->offset;
        // Code a packer puts there later ("when:") is in no mapping of the
        // file, and may be in none at all yet. What it is placed on is
        // decided by what the memory holds, in place_cold().
        if (entry->expect.empty() && !this->within_library(drakvuf, pid, proc_base, exe_base, va))
        {
            PRINT_DEBUG("[LIBMON] pid %d: %s at 0x%lx is not in %s, not hooked\n", pid,
                entry->function_name.c_str(), va, path->c_str());
            continue;
        }
        waiting.push_back(deferred_hook{ entry, path, exe_base, proc_base, dtb, va, 0, "" });
    }

    // A process taken up at startup, or one the list named late, has run and
    // may have most of its pages
    this->place_cold(drakvuf, info, pid);
}

void libmon::place_cold(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid)
{
    auto it = this->cold.find(pid);
    if (it != this->cold.end())
    {
        auto& targets = it->second;
        targets.erase(std::remove_if(targets.begin(), targets.end(), [&](const deferred_hook& target)
        {
            bool resident = false;
            {
                vmi_lock_guard vmi(drakvuf);
                page_info_t pinfo;
                resident = VMI_SUCCESS == vmi_pagetable_lookup_extended(vmi, target.dtb, target.va, &pinfo);
            }

            // Code that is unpacked later: wherever the address is backed
            // from, nothing is placed until it holds that code. Before, it
            // holds the packer's own, or what the packer reads.
            const auto& expect = target.config->expect;
            if (!expect.empty())
            {
                if (resident)
                    return hook_code_present(drakvuf, expect, target.dtb, target.va)
                        && this->place_hook(drakvuf, info, pid, target.dtb, *target.config, target.so_path,
                            target.so_base, target.va);

                // A program run from memory (memfd) is a file of pages
                // already written: there before it is first touched
                addr_t frame = 0;
                uint8_t bytes[HOOK_EXPECT_MAX];
                const size_t size = std::min<size_t>(expect.size(), VMI_PS_4KB - (target.va & (VMI_PS_4KB - 1)));
                if (!drakvuf_linux_file_page_frame(drakvuf, target.proc_base, target.va, &frame))
                    return false;
                {
                    vmi_lock_guard vmi(drakvuf);
                    if (VMI_SUCCESS != vmi_read_pa(vmi, frame, size, bytes, nullptr))
                        return false;
                }
                return hook_code_matches(expect, bytes, size)
                    && this->place_hook(drakvuf, info, pid, target.dtb, *target.config, target.so_path,
                        target.so_base, target.va, frame);
            }

            if (resident)
                return this->place_hook(drakvuf, info, pid, target.dtb, *target.config, target.so_path,
                        target.so_base, target.va);

            // Not touched yet, which is every page at exec. The kernel has a
            // file that was just written in its page cache, and the frame
            // there is the one a fault will map: the hook goes in before the
            // program has run, and no fault has to be waited for.
            addr_t pa = 0;
            if (!drakvuf_linux_file_page_frame(drakvuf, target.proc_base, target.va, &pa))
                return false;
            return this->place_hook(drakvuf, info, pid, target.dtb, *target.config, target.so_path,
                    target.so_base, target.va, pa);
        }), targets.end());

        if (targets.empty())
            this->cold.erase(it);
    }
    this->hold_fault_hook();
}

void libmon::hold_fault_hook()
{
    if (this->cold.empty() && this->writable_code.empty())
        this->fault_hook.reset();
    else if (!this->fault_hook)
    {
        this->fault_hook = createSyscallHook("handle_mm_fault", &libmon::fault_cb);
        if (!this->fault_hook)
            PRINT_DEBUG("[LIBMON] handle_mm_fault not hookable: cold executable hooks stay unplaced, and those on copied pages are lost\n");
    }
}

event_response_t libmon::fault_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // handle_mm_fault(vma, address, flags, regs); (mm, vma, address, flags)
    // before Linux 4.8. Whichever is the address, the other is a kernel
    // pointer or a few flag bits and near no hook.
    addr_t second = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t third = drakvuf_get_function_argument(drakvuf, info, 3);

    // In code that can be written: the fault may be the one that copies the
    // page. Of whichever process, as another one can write to it too.
    bool near = std::any_of(this->writable_code.begin(), this->writable_code.end(), [&](const auto& code)
    {
        return code.second.count(page_of(second)) || code.second.count(page_of(third));
    });

    auto it = this->cold.find(info->proc_data.pid);
    near = near || (it != this->cold.end() && std::any_of(it->second.begin(), it->second.end(), [&](const deferred_hook& target)
    {
        // Code that is unpacked is written to a page long after the fault
        // that brought the page, and made executable with no fault at all:
        // any fault of the process is a time to look again
        if (!target.config->expect.empty())
            return true;

        addr_t low = target.va > FAULT_AROUND ? target.va - FAULT_AROUND : 0;
        addr_t high = target.va + FAULT_AROUND;
        return (second >= low && second < high) || (third >= low && third < high);
    }));
    if (!near)
        return VMI_EVENT_RESPONSE_NONE;

    // The page is there when the fault returns, and the instruction that
    // faulted has not run: the first call of a function is caught too.
    auto key = std::make_pair(info->proc_data.pid, info->proc_data.tid);
    auto hook = this->createReturnHook<fault_result>(info, &libmon::fault_ret_cb);
    if (hook)
    {
        auto params = libhook::GetTrapParams<fault_result>(hook->trap_);
        params->pages = { page_of(second), page_of(third) };
    }
    if (hook)
        this->fault_returns[key] = std::move(hook);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t libmon::fault_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<fault_result>(info);
    if (!params->verifyResultCallParams(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    vmi_pid_t pid = info->proc_data.pid;
    flush_translations(drakvuf, info->regs->cr3);
    this->place_cold(drakvuf, info, pid);

    for (const auto& [owner, code] : this->writable_code)
        for (addr_t page : params->pages)
            if (code.count(page))
                this->follow_copied_pages(drakvuf, info, owner, page, VMI_PS_4KB);

    this->fault_returns.erase(std::make_pair(pid, info->proc_data.tid));
    return VMI_EVENT_RESPONSE_NONE;
}

void libmon::on_fork(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t parent_pid,
    vmi_pid_t pid, addr_t child_base, addr_t dtb)
{
    this->reload_hooks(drakvuf, info);

    // The same program: a list that grows later may name it in the child too
    if (auto exe = this->executables.find(parent_pid); exe != this->executables.end())
    {
        const auto& child = this->executables[pid] = executable{ child_base, dtb, exe->second.path, exe->second.base };
        this->print_executable(pid, child, parent_pid);
    }

    auto parent = this->libs.find(parent_pid);
    if (parent == this->libs.end() || this->libs.count(pid))
        return;

    // The parent's copies are the child's too, until one of them writes again
    if (auto code = this->writable_code.find(parent_pid); code != this->writable_code.end())
        this->writable_code[pid] = std::set<addr_t>(code->second);

    // Everything known of the parent holds in the child: the same files at
    // the same addresses. Hooks in libraries and in the executable alike --
    // a child that never execs is otherwise unseen for all its life, and
    // that is how a daemon and most bots run.
    process_libs child = parent->second;
    child.proc_base = child_base;
    child.dtb = dtb;
    child.writers.clear();
    this->libs[pid] = std::move(child);

    if (!this->room_for_hooks(pid, this->hooks_of(parent_pid)))
    {
        this->print_not_tracked(pid, "too many hooks: the parent's are not passed on to this child");
        return;
    }

    // A fork shares the parent's frames, so its breakpoints are the child's:
    // the same ones, answering for one pid more
    for (auto& [pa, shared] : this->pa_hooks)
    {
        auto hooks = shared.by_pid.find(parent_pid);
        if (hooks == shared.by_pid.end())
            continue;

        std::vector<hooked_function> inherited = hooks->second;
        for (const auto& hook : inherited)
            this->hooked_keys.insert(std::make_pair(pid, hook.va));
        shared.by_pid[pid] = std::move(inherited);
    }

    // And what was still waiting for a page or a symbol table waits in the
    // child too, read through the child's own page tables
    auto carry = [&](std::map<vmi_pid_t, std::vector<deferred_hook>>& waiting)
    {
        auto it = waiting.find(parent_pid);
        if (it == waiting.end())
            return false;

        std::vector<deferred_hook> targets = it->second;
        for (auto& target : targets)
        {
            target.proc_base = child_base;
            target.dtb = dtb;
        }
        waiting[pid] = std::move(targets);
        return true;
    };
    carry(this->cold);
    if (carry(this->deferred) && !this->cr3_hook)
        this->cr3_hook = createCr3Hook(&libmon::cr3_cb);
}

event_response_t libmon::cr3_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    // Every process with deferred hooks in turn, from where the last tick stopped
    std::vector<vmi_pid_t> pids;
    pids.reserve(this->deferred.size());
    for (auto it = this->deferred.lower_bound(this->next_deferred); it != this->deferred.end(); ++it)
        pids.push_back(it->first);
    for (auto it = this->deferred.begin(); it != this->deferred.end() && it->first < this->next_deferred; ++it)
        pids.push_back(it->first);

    unsigned budget = DEFERRED_TICK_BUDGET;
    for (auto pid : pids)
    {
        if (!budget)
        {
            this->next_deferred = pid;
            break;
        }
        this->flush_deferred(drakvuf, info, pid, budget);
    }

    if (this->deferred.empty())
        this->cr3_hook.reset();

    return VMI_EVENT_RESPONSE_NONE;
}

bool libmon::place_hook(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid, addr_t dtb,
    const plugin_target_config_entry_t& entry, const so_path_t& so_path,
    addr_t so_base, addr_t va, std::optional<addr_t> pa)
{
    auto key = std::make_pair(pid, va);
    if (this->hooked_keys.count(key))
        return true;

    addr_t hook_pa;
    if (pa)
        hook_pa = *pa;
    else
    {
        vmi_lock_guard vmi(drakvuf);
        if (VMI_SUCCESS != vmi_pagetable_lookup(vmi, dtb, va, &hook_pa))
            return false;
    }

    // Another process may have hooked the function in the same frame of the library already
    auto it = this->pa_hooks.find(hook_pa);
    if (it == this->pa_hooks.end())
    {
        drakvuf_trap_t* trap = register_trap(info, &libmon::function_hook_cb,
                breakpoint_at_pa(hook_pa), entry.function_name.c_str(), UNLIMITED_TTL);
        if (!trap)
            return false;

        it = this->pa_hooks.emplace(hook_pa, pa_hook{ trap, {} }).first;
    }

    it->second.by_pid[pid].push_back(hooked_function{ &entry, so_path, so_base, va });
    this->hooked_keys.insert(key);

    // Whether this page can be written is not known here
    if (auto code = this->writable_code.find(pid); code != this->writable_code.end())
        code->second.insert(page_of(va));

    // Not attributed to `info`: this can run off the CR3 tick, where the
    // process executing is unrelated to the one being hooked. Pass no trap
    // info and name the target process explicitly.
    fmt::print(m_output_format, "libmon", drakvuf, nullptr,
        keyval("Event", fmt::Rstr("hook_placed")),
        keyval("PID", fmt::Nval(pid)),
        keyval("Library", fmt::Estr(*so_path)),
        keyval("Function", fmt::Qstr(entry.function_name)),
        keyval("Address", fmt::Xval(va))
    );

    return true;
}

bool libmon::within_library(drakvuf_t drakvuf, vmi_pid_t pid, addr_t proc_base,
    addr_t so_base, addr_t va) const
{
    addr_t mmap_rva = 0;
    if (drakvuf_get_kernel_struct_member_rva(drakvuf, "mm_struct", "mmap", &mmap_rva))
    {
        addr_t so_file = 0, va_file = 0;
        return drakvuf_linux_find_vma_file(drakvuf, proc_base, so_base, &so_file)
            && drakvuf_linux_find_vma_file(drakvuf, proc_base, va, &va_file)
            && so_file && so_file == va_file;
    }

    // No VMA list to ask. The extent is the library's own headers, which the
    // same forger writes, so this is a bound and not a proof.
    auto proc = this->libs.find(pid);
    if (proc == this->libs.end())
        return false;
    auto so = proc->second.loaded->find(so_base);
    if (so == proc->second.loaded->end())
        return false;
    addr_t end = so->second.end ? so->second.end : so_base + MODULE_SPAN_CAP;
    return va >= so_base && va < end;
}

std::optional<addr_t> libmon::find_shared_pa(drakvuf_t drakvuf, vmi_pid_t pid,
    const deferred_hook& target) const
{
    // Same path, but not necessarily the same file: a library can be replaced
    // on disk while the old inode stays mapped, and then the same offset is a
    // different function. Only a mapping with the same build ID is the same
    // file, a library without one is not reached through other processes.
    if (!target.va || target.build_id.empty())
        return std::nullopt;

    const addr_t offset = target.va - target.so_base;

    for (const auto& [other_pid, other] : this->libs)
    {
        // Nor is a page the other has written to the file's any more
        if (other_pid == pid || other.code_writable || other.copied_pages)
            continue;

        for (const auto& [other_base, library] : *other.loaded)
        {
            if (library.build_id != target.build_id)
                continue;

            // The donor's own mapping must hold the address: the target's
            // library, where the offset came from, can be a forgery carrying
            // the donor's build ID (review L-14)
            if (!this->within_library(drakvuf, other_pid, other.proc_base, other_base, other_base + offset))
                continue;

            addr_t pa = 0;
            {
                vmi_lock_guard vmi(drakvuf);
                if (VMI_SUCCESS != vmi_pagetable_lookup(vmi, other.dtb, other_base + offset, &pa))
                    continue;
            }

            PRINT_DEBUG("[LIBMON] pid %d: %s at 0x%lx is cold, reached via pid %d -> pa 0x%lx\n",
                pid, target.config->function_name.c_str(), target.va, other_pid, pa);

            return pa;
        }
    }

    return std::nullopt;
}

// Safe from anywhere: resolution and trap insertion both go through the
// target's own page tables, so it need not be the process running.
void libmon::flush_deferred(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid, unsigned& budget)
{
    auto it = this->deferred.find(pid);
    if (it == this->deferred.end() || !budget)
        return;

    auto& targets = it->second;

    // Still unresolved: the library's .dynsym was unreadable last time. One
    // lookup per library for all of them, and not more often than every
    // RESOLVE_INTERVAL_US, since that reads the whole symbol table.
    gint64 now = g_get_monotonic_time();
    auto& last = this->last_resolve[pid];
    if (now - last >= RESOLVE_INTERVAL_US)
    {
        last = now;

        std::map<addr_t, std::vector<deferred_hook*>> unresolved;   // by load address
        for (auto& target : targets)
            if (!target.va)
                unresolved[target.so_base].push_back(&target);

        for (auto& [so_base, hooks] : unresolved)
        {
            std::vector<const plugin_target_config_entry_t*> entries;
            for (auto hook : hooks)
                entries.push_back(hook->config);

            auto vas = this->resolve_symbols(drakvuf, hooks[0]->proc_base, hooks[0]->dtb, so_base, hooks[0]->build_id, entries);
            for (size_t i = 0; i < hooks.size(); i++)
                hooks[i]->va = vas[i];
        }
    }

    for (auto target = targets.begin(); target != targets.end() && budget; )
    {
        if (target->va == SYMBOL_ABSENT)
        {
            PRINT_DEBUG("[LIBMON] pid %d: %s doesn't define %s\n", pid, target->so_path->c_str(),
                target->config->function_name.c_str());
            target = targets.erase(target);
            continue;
        }

        if (target->va && !this->within_library(drakvuf, pid, target->proc_base, target->so_base, target->va))
        {
            PRINT_DEBUG("[LIBMON] pid %d: %s at 0x%lx is not in %s, not hooked\n", pid,
                target->config->function_name.c_str(), target->va, target->so_path->c_str());
            target = targets.erase(target);
            continue;
        }

        budget--;

        // Resident: placed through the process's own page tables. Otherwise
        // the frame is looked for elsewhere.
        bool resident = false;
        if (target->va)
        {
            vmi_lock_guard vmi(drakvuf);
            page_info_t pinfo;
            resident = (VMI_SUCCESS == vmi_pagetable_lookup_extended(vmi, target->dtb,
                            target->va, &pinfo));
        }

        if (resident && this->place_hook(drakvuf, info, pid, target->dtb, *target->config,
                target->so_path, target->so_base, target->va))
        {
            target = targets.erase(target);
            continue;
        }

        // Not resident in this process. The page may still exist, faulted in
        // by someone else mapping the same library, in which case breakpoint
        // the frame directly rather than waiting for this process to touch a
        // function it may never call.
        if (!resident)
        {
            if (auto pa = this->find_shared_pa(drakvuf, pid, *target))
            {
                if (this->place_hook(drakvuf, info, pid, target->dtb, *target->config,
                        target->so_path, target->so_base, target->va, pa))
                {
                    target = targets.erase(target);
                    continue;
                }
            }

            // No process has the page, but the page cache may: a library
            // only this process maps, at a function nothing has called
            addr_t cached = 0;
            if (target->va && drakvuf_linux_file_page_frame(drakvuf, target->proc_base, target->va, &cached)
                && this->place_hook(drakvuf, info, pid, target->dtb, *target->config,
                    target->so_path, target->so_base, target->va, cached))
            {
                target = targets.erase(target);
                continue;
            }
        }

        if (++target->attempts > DEFERRED_MAX_ATTEMPTS)
        {
            PRINT_DEBUG("[LIBMON] pid %d: giving up on %s at 0x%lx\n", pid,
                target->config->function_name.c_str(), target->va);
            target = targets.erase(target);
            continue;
        }

        // Not vmi_request_page_fault(): it kills the monitored process
        // (a0cd6a16). What is left is a page that no process has and that the
        // page cache does not, or cannot be asked for (Linux 6.1 on). Retried.
        ++target;
    }

    if (targets.empty())
    {
        this->deferred.erase(it);
        this->last_resolve.erase(pid);
    }
}

template<typename Drop>
void libmon::drop_hooks(vmi_pid_t pid, Drop drop)
{
    for (auto it = this->pa_hooks.begin(); it != this->pa_hooks.end(); )
    {
        auto by_pid = it->second.by_pid.find(pid);
        if (by_pid != it->second.by_pid.end())
        {
            auto& hooks = by_pid->second;
            hooks.erase(std::remove_if(hooks.begin(), hooks.end(), [&](const hooked_function& hook)
            {
                if (!drop(hook))
                    return false;
                this->hooked_keys.erase(std::make_pair(pid, hook.va));
                return true;
            }), hooks.end());

            if (hooks.empty())
                it->second.by_pid.erase(by_pid);
        }

        // The last process with a hook here is gone
        if (it->second.by_pid.empty())
        {
            this->destroy_trap(it->second.trap);
            it = this->pa_hooks.erase(it);
        }
        else
            ++it;
    }
}

std::set<addr_t> libmon::hooked_pages(vmi_pid_t pid, addr_t start, uint64_t len) const
{
    std::set<addr_t> pages;
    for (auto it = this->hooked_keys.lower_bound({ pid, start }); it != this->hooked_keys.end() && it->first == pid && it->second - start < len; ++it)
        pages.insert(page_of(it->second));

    // One that waits for its page is placed on what is in the page cache
    if (auto waiting = this->deferred.find(pid); waiting != this->deferred.end())
        for (const auto& target : waiting->second)
            if (target.va >= start && target.va - start < len && target.va != SYMBOL_ABSENT)
                pages.insert(page_of(target.va));

    // ld.so's, where what is loaded later is seen
    const addr_t brk = this->rendezvous->breakpoint_of(pid);
    if (brk && brk >= start && brk - start < len)
        pages.insert(page_of(brk));
    return pages;
}

event_response_t libmon::mprotect_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    constexpr uint64_t WRITE = 2;       // PROT_WRITE

    // do_mprotect_pkey(start, len, prot, pkey)
    const vmi_pid_t pid = info->proc_data.pid;
    const addr_t start = page_of(drakvuf_get_function_argument(drakvuf, info, 1));
    const uint64_t len = drakvuf_get_function_argument(drakvuf, info, 2);
    const uint64_t prot = drakvuf_get_function_argument(drakvuf, info, 3);

    const auto pages = this->hooked_pages(pid, start, len);
    if (pages.empty())
        return VMI_EVENT_RESPONSE_NONE;

    auto proc = this->libs.find(pid);
    if (proc == this->libs.end())
        return VMI_EVENT_RESPONSE_NONE;

    // Pages of its own that it put in place of the library's
    this->follow_copied_pages(drakvuf, info, pid, start, len);

    if (!(prot & WRITE))
    {
        // Until this has returned, and if it fails, they are as they were
        if (this->writable_code.count(pid))
            if (auto hook = this->createReturnHook<protect_result>(info, &libmon::mprotect_ret_cb))
            {
                auto params = libhook::GetTrapParams<protect_result>(hook->trap_);
                params->start = start;
                params->len = len;
                this->protect_returns[std::make_pair(pid, info->proc_data.tid)] = std::move(hook);
            }
        return VMI_EVENT_RESPONSE_NONE;
    }

    this->writable_code[pid].insert(pages.begin(), pages.end());
    this->hold_fault_hook();
    if (!proc->second.code_writable)
    {
        proc->second.code_writable = true;
        if (!this->fault_hook)
            this->print_not_tracked(pid, "it made hooked code writable: calls can be missing from then on");
        else
            fmt::print(m_output_format, "libmon", drakvuf, nullptr,
                keyval("Event", fmt::Rstr("code_writable")),
                keyval("PID", fmt::Nval(pid)),
                keyval("Address", fmt::Xval(start)),
                keyval("Length", fmt::Xval(len)),
                keyval("Protection", fmt::Nval(prot))
            );
    }
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t libmon::mprotect_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<protect_result>(info);
    if (!params->verifyResultCallParams(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    const vmi_pid_t pid = info->proc_data.pid;
    auto code = this->writable_code.find(pid);
    if (code != this->writable_code.end() && !static_cast<uint32_t>(info->regs->rax))
    {
        auto& pages = code->second;
        for (auto page = pages.lower_bound(params->start); page != pages.end() && *page - params->start < params->len; )
            page = pages.erase(page);
        if (pages.empty())
            this->writable_code.erase(code);
        this->hold_fault_hook();
    }

    this->protect_returns.erase(std::make_pair(pid, info->proc_data.tid));
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t libmon::remote_write_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    constexpr uint64_t WRITE = 1;       // FOLL_WRITE

    // __access_remote_vm(mm, addr, buf, len, gup_flags). Nearly every call only
    // reads: a command line for ps, or what a debugger looks at.
    if (!(drakvuf_get_function_argument(drakvuf, info, 5) & WRITE))
        return VMI_EVENT_RESPONSE_NONE;

    const addr_t mm = drakvuf_get_function_argument(drakvuf, info, 1);
    const addr_t start = drakvuf_get_function_argument(drakvuf, info, 2);
    const uint32_t size = drakvuf_get_function_argument(drakvuf, info, 4);
    const uint64_t len = page_of(start + size + VMI_PS_4KB - 1) - page_of(start);

    std::vector<vmi_pid_t> targets;
    for (const auto& [pid, proc] : this->libs)
    {
        if (this->hooked_pages(pid, page_of(start), len).empty())
            continue;
        addr_t its_mm = 0;
        vmi_lock_guard vmi(drakvuf);
        if (VMI_SUCCESS == vmi_read_addr_va(vmi, proc.proc_base + this->task_mm, 0, &its_mm) && its_mm == mm)
            targets.push_back(pid);
    }
    if (targets.empty())
        return VMI_EVENT_RESPONSE_NONE;

    if (auto hook = this->createReturnHook<remote_write_result>(info, &libmon::remote_write_ret_cb))
    {
        auto params = libhook::GetTrapParams<remote_write_result>(hook->trap_);
        params->targets = std::move(targets);
        params->start = start;
        params->size = size;
        this->remote_returns[std::make_pair(info->proc_data.pid, info->proc_data.tid)] = std::move(hook);
    }
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t libmon::remote_write_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<remote_write_result>(info);
    if (!params->verifyResultCallParams(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    const vmi_pid_t writer = info->proc_data.pid;
    const int32_t written = info->regs->rax;
    for (vmi_pid_t pid : params->targets)
    {
        auto proc = this->libs.find(pid);
        if (proc == this->libs.end() || written <= 0)
            continue;
        this->follow_copied_pages(drakvuf, info, pid, page_of(params->start),
            page_of(params->start + params->size + VMI_PS_4KB - 1) - page_of(params->start));
        if (proc->second.writers.insert(writer).second)
            fmt::print(m_output_format, "libmon", drakvuf, nullptr,
                keyval("Event", fmt::Rstr("code_written")),
                keyval("PID", fmt::Nval(pid)),
                keyval("Writer", fmt::Nval(writer)),
                keyval("Address", fmt::Xval(params->start)),
                keyval("Length", fmt::Xval(static_cast<uint64_t>(written)))
            );
    }

    this->remote_returns.erase(std::make_pair(info->proc_data.pid, info->proc_data.tid));
    return VMI_EVENT_RESPONSE_NONE;
}

void libmon::follow_copied_pages(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid, addr_t start, uint64_t len)
{
    auto proc = this->libs.find(pid);
    if (proc == this->libs.end())
        return;
    const addr_t dtb = proc->second.dtb;
    flush_translations(drakvuf, dtb);

    const addr_t brk = this->rendezvous->breakpoint_of(pid);
    if (brk && brk >= start && brk - start < len && !this->rendezvous->follow_copied_page(drakvuf, info, pid))
        this->print_not_tracked(pid, "the breakpoint of its dynamic linker could not follow a page it wrote to: what it loads from then on is not monitored");

    std::vector<hooked_function> moved;
    for (const auto& [pa, shared] : this->pa_hooks)
    {
        auto hooks = shared.by_pid.find(pid);
        if (hooks == shared.by_pid.end())
            continue;
        for (const auto& hook : hooks->second)
        {
            if (hook.va < start || hook.va - start >= len)
                continue;

            // Not there at all: not touched since, or the kernel took it back
            addr_t now = 0;
            vmi_lock_guard vmi(drakvuf);
            if (VMI_SUCCESS == vmi_pagetable_lookup(vmi, dtb, hook.va, &now) && now != pa)
                moved.push_back(hook);
        }
    }
    if (moved.empty())
        return;
    proc->second.copied_pages = true;

    this->drop_hooks(pid, [&](const hooked_function& hook)
    {
        return std::any_of(moved.begin(), moved.end(), [&](const hooked_function& other)
        {
            return other.va == hook.va;
        });
    });

    bool placed = true;
    for (const auto& hook : moved)
        placed = this->place_hook(drakvuf, info, pid, dtb, *hook.config, hook.so_path, hook.so_base, hook.va) && placed;
    if (!placed && !proc->second.hooks_lost)
    {
        proc->second.hooks_lost = true;
        this->print_not_tracked(pid, "a hook could not be placed on the process's own copy of a page: calls can be missing from then on");
    }
}

// dlclose. The same reasoning as on_process_reset(), for one library rather
// than the whole address space: the range is unmapped and a later dlopen may
// reuse it, so a breakpoint left behind would sit over unrelated code.
void libmon::on_so_removed(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const so_view_t& so)
{
    UNUSED(drakvuf);
    UNUSED(info);

    auto proc = this->libs.find(so.pid);
    if (proc != this->libs.end())
    {
        proc->second.loaded.own().erase(so.base);
        if (proc->second.loaded->empty())
            this->libs.erase(proc);
    }

    auto deferred_it = this->deferred.find(so.pid);
    if (deferred_it != this->deferred.end())
    {
        auto& targets = deferred_it->second;
        targets.erase(std::remove_if(targets.begin(), targets.end(),
                [&](const deferred_hook& target)
        {
            return target.so_base == so.base;
        }), targets.end());

        if (targets.empty())
        {
            this->deferred.erase(deferred_it);
            this->last_resolve.erase(so.pid);
        }
    }

    // Calls still in flight are deliberately left alone. Their return
    // addresses are in whoever called into this library, which is still
    // mapped, so they can still complete -- and a dlclose from inside a
    // hooked function is exactly the case that would lose an event here.

    [[maybe_unused]] unsigned dropped = 0;
    this->drop_hooks(so.pid, [&](const hooked_function& hook)
    {
        if (hook.so_base != so.base)
            return false;
        dropped++;
        return true;
    });

    if (auto code = this->writable_code.find(so.pid); code != this->writable_code.end())
    {
        auto& pages = code->second;
        for (auto page = pages.begin(); page != pages.end(); )
            page = this->hooked_pages(so.pid, *page, VMI_PS_4KB).empty() ? pages.erase(page) : std::next(page);
        if (pages.empty())
            this->writable_code.erase(code);
        this->hold_fault_hook();
    }

    PRINT_DEBUG("[LIBMON] pid %d: %s unloaded, dropped %u hook(s)\n",
        so.pid, so.path->c_str(), dropped);
}

// The pid's address space is gone (exit, or a further exec), so every VA we
// resolved in it is now meaningless: remove the breakpoints rather than
// leaving them armed over whatever gets mapped there next.
void libmon::on_process_reset(vmi_pid_t pid, bool mapped)
{
    this->executables.erase(pid);
    for (auto* waiting : { &this->protect_returns, &this->remote_returns })
        for (auto it = waiting->begin(); it != waiting->end(); )
            it = it->first.first == pid ? waiting->erase(it) : std::next(it);

    // An exit is one of the few things that happen all the time in a guest,
    // which makes it a clock to look at the list on
    this->reload_hooks(this->drakvuf, nullptr);

    // Told of every exec and exit in the guest; most are of processes nothing
    // was ever placed in, and the walk over the breakpoints below is not free
    if (!this->libs.count(pid) && !this->deferred.count(pid) && !this->cold.count(pid))
        return;

    this->deferred.erase(pid);
    this->last_resolve.erase(pid);
    this->libs.erase(pid);

    this->cold.erase(pid);
    this->writable_code.erase(pid);
    this->hold_fault_hook();
    for (auto it = this->fault_returns.begin(); it != this->fault_returns.end(); )
        it = it->first.first == pid ? this->fault_returns.erase(it) : std::next(it);

    // Report any call still in flight without its return: the return address
    // belongs to an address space that no longer exists.
    this->returns.forget_process(pid, mapped);

    this->drop_hooks(pid, [](const hooked_function&)
    {
        return true;
    });
}

event_response_t libmon::function_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto plugin = get_trap_plugin<libmon>(info);

    auto it = plugin->pa_hooks.find(info->trap_pa);
    if (it == plugin->pa_hooks.end() || it->second.trap != info->trap)
    {
        PRINT_DEBUG("[LIBMON] hook hit for an unknown trap, ignoring\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    // The breakpoint lives in a physical page of libc, which every process
    // mapping the library shares, so this fires for processes we never hooked.
    // Report only the hooks of the process running.
    auto hooks = it->second.by_pid.find(info->proc_data.pid);
    if (hooks == it->second.by_pid.end())
        return VMI_EVENT_RESPONSE_NONE;

    // Copied: retrying the deferred hooks below may add to this breakpoint's
    std::vector<hooked_function> targets = hooks->second;

    flush_translations(drakvuf, info->regs->cr3);

    PRINT_DEBUG("[LIBMON] hook hit: pid %d rip=0x%lx (%s)\n",
        info->proc_data.pid, info->regs->rip,
        info->trap && info->trap->name ? info->trap->name : "?");

    // The process is running, so its pages may have arrived: try its deferred
    // hooks before the tick does.
    unsigned budget = DEFERRED_HIT_BUDGET;
    plugin->flush_deferred(drakvuf, info, info->proc_data.pid, budget);

    for (const auto& target : targets)
        plugin->on_call(drakvuf, info, target);

    auto proc = plugin->libs.find(info->proc_data.pid);
    if (proc != plugin->libs.end() && proc->second.code_writable
        && g_get_monotonic_time() - proc->second.checked_at > COPIED_PAGES_INTERVAL_US)
    {
        proc->second.checked_at = g_get_monotonic_time();
        plugin->follow_copied_pages(drakvuf, info, info->proc_data.pid, 0, ~(uint64_t)0);
    }

    return VMI_EVENT_RESPONSE_NONE;
}

void libmon::on_call(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const hooked_function& target)
{
    // Read the arguments here, at entry: by the time the function returns its
    // stack frame is gone and the argument registers have been reused.
    const auto& config = *target.config;

    std::vector<uint64_t> arguments;
    arguments.reserve(config.argument_printers.size());
    for (size_t i = 1; i <= config.argument_printers.size(); i++)
        arguments.push_back(read_hook_argument(drakvuf, info, config.abi, i));

    // One breakpoint per return address, shared by the calls returning there.
    // Kept between calls only in code mapped from a file: writing to the page
    // of a breakpoint pauses the VM to copy it again, which JIT code does a lot.
    addr_t ret_addr = drakvuf_get_function_return_address(drakvuf, info);

    if (this->no_retval || config.no_retval)
    {
        this->print_call(drakvuf, info, config, *target.so_path, ret_addr, arguments, std::nullopt);
        return;
    }

    bool transient = !this->in_mapped_file(info->proc_data.pid, ret_addr);
#ifdef DRAKVUF_DEBUG
    if (ret_addr)
        this->count_return_page(drakvuf, info, ret_addr, transient);
#endif
    std::vector<std::string> printed;
    if (config.function_name.rfind("exec", 0) == 0 || config.function_name == "fexecve")
        for (size_t i = 0; i < arguments.size(); i++)
            printed.push_back(print_argument(drakvuf, info, config.argument_printers, arguments, i, std::nullopt));

    auto result = ret_addr
        ? this->returns.track(drakvuf, info, ret_addr,
            pending_call{ &config, target.so_path, arguments, ret_addr, std::move(printed) }, transient)
        : return_track_result::untranslated;
    if (result != return_track_result::tracked)
    {
        // Report the call anyway, without a return value: losing one field
        // beats losing the event. Logged because the two look identical in
        // the output otherwise.
        PRINT_DEBUG("[LIBMON] pid %d: no return hook for %s, reporting at entry\n",
            info->proc_data.pid, config.function_name.c_str());

        this->print_call(drakvuf, info, config, *target.so_path, ret_addr, arguments, std::nullopt);
    }
}

void libmon::print_call(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    const plugin_target_config_entry_t& config, const std::string& so_path, addr_t ret_addr,
    const std::vector<uint64_t>& arguments, std::optional<uint64_t> return_value)
{
    const auto& printers = config.argument_printers;

    std::vector<fmt::Rstr<std::string>> fmt_args;
    fmt_args.reserve(arguments.size());

    // A buffer with the length its length argument, or the return value, says
    for (size_t i = 0; i < arguments.size() && i < printers.size(); i++)
        fmt_args.push_back(fmt::Rstr(print_argument(drakvuf, info, printers, arguments, i, return_value)));

    this->print_record(drakvuf, info, config, so_path, ret_addr, fmt_args, return_value);
}

void libmon::print_lost_call(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const pending_call& call)
{
    const auto& printers = call.config->argument_printers;
    const bool mapped = info->regs->cr3;
    if (mapped)
        flush_translations(drakvuf, info->regs->cr3);

    // What the call was to fill in is left out. Of a pointer into an address
    // space that is gone there is the address, as of one that cannot be read.
    std::vector<fmt::Rstr<std::string>> fmt_args;
    for (size_t i = 0; i < call.arguments.size() && i < printers.size(); i++)
        if (i < call.printed.size())
            fmt_args.push_back(fmt::Rstr(call.printed[i]));
        else if (printers[i]->reads_output())
            continue;
        else if (mapped || dynamic_cast<const NarrowIntegerPrinter*>(printers[i].get()))
            fmt_args.push_back(fmt::Rstr(print_argument(drakvuf, info, printers, call.arguments, i, std::nullopt)));
        else
            fmt_args.push_back(fmt::Rstr(printers[i]->ArgumentPrinter::print(drakvuf, info, call.arguments[i])));

    this->print_record(drakvuf, info, *call.config, *call.so_path, call.ret_addr, fmt_args, std::nullopt);
}

void libmon::print_record(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    const plugin_target_config_entry_t& config, const std::string& so_path, addr_t ret_addr,
    const std::vector<fmt::Rstr<std::string>>& fmt_args, std::optional<uint64_t> return_value)
{
    // The output formatters emit the trap's name as Method, and both the hook
    // and the return breakpoint are shared, so name a copy after the function.
    drakvuf_trap_t trap = *info->trap;
    trap.name = config.function_name.c_str();
    drakvuf_trap_info_t call_info = *info;
    call_info.trap = &trap;

    std::optional<fmt::Xval<uint64_t>> fmt_retval;
    if (return_value)
        fmt_retval = fmt::Xval(*return_value);

    // No Function field: the output formatters already emit the trap's name
    // as Method. Caller: where the call returns to -- not rip, the hooked
    // function itself when reporting at entry. Not capemon's caller (the
    // first return address outside the system libraries, apimon's): that
    // takes unwinding with each library's .eh_frame, which nothing here does.
    // No ParentCaller: no CAPE signature reads it (community, 2026-11-11).
    fmt::print(m_output_format, "libmon", drakvuf, &call_info,
        keyval("Event", fmt::Rstr("api_called")),
        // Estr: link_map.l_name, written by the process
        keyval("Library", fmt::Estr(so_path)),
        keyval("Caller", fmt::Xval(ret_addr)),
        keyval("ReturnValue", fmt_retval),
        keyval("Arguments", fmt_args)
    );
}