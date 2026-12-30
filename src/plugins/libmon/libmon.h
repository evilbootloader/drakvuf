#ifndef _INCLUDE_LIBMON
#define _INCLUDE_LIBMON

#include <array>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "plugins/plugins_ex.h"
#include "plugins/helpers/return_tracker.h"
#include "libusermode-linux/dl_rendezvous.hpp"
#include "libusermode-linux/utils.hpp"
#include "module_map.hpp"

struct libmon_config
{
    const char* so_hooks_list;
    bool print_no_addr;

    // Skip return hooks. Each is a second breakpoint per call, placed and torn
    // down as the call runs, so on a hot function the cost is real; without
    // them ReturnValue is absent and events are reported at entry instead.
    bool no_retval;
};

// Linux counterpart to apimon: logs calls to configured exported functions in
// shared objects loaded by guest processes. Library discovery is delegated to
// dl_rendezvous; libmon resolves the wanted symbols in each newly mapped .so
// and breakpoints them.
//
// And to functions of the executable itself, which has no export to name them
// by: entries of the list that give an offset and whose module is the
// executable's path. The one way a statically linked program is seen above
// its system calls.
class libmon : public pluginex
{
public:
    libmon(drakvuf_t drakvuf, const libmon_config* c, output_format_t output);

    // Logs what arming cost, in debug builds only. The arming tick hooks
    // every user page fault in the guest while any process is waiting, so on
    // a guest that starts processes constantly it may be installed for most
    // of a run -- worth measuring on a real workload rather than guessing at,
    // but a diagnostic rather than something to put in the event stream.
    bool stop_impl() override;

private:
    // One process's hook on a function
    struct hooked_function
    {
        // Points into wanted_hooks or one of added_hooks, none of which
        // changes once hooks point into it, so the entry never moves.
        const plugin_target_config_entry_t* config;
        so_path_t so_path;
        // The library's load address, not the hook's. Identifies which
        // library to tear down on dlclose, where the path cannot: a library
        // can be unloaded and another mapped at a different base under the
        // same path before we observe either.
        addr_t so_base;
        addr_t va;
    };

    // The breakpoint on one physical address and the hooks every process has
    // there. Library text is shared, so one breakpoint fires for all the
    // processes mapping the library, and the callback picks the hooks of the
    // process that hit it. A breakpoint per process would run as many
    // callbacks on every call, all but one of them for nothing.
    struct pa_hook
    {
        drakvuf_trap_t* trap;
        std::unordered_map<vmi_pid_t, std::vector<hooked_function>> by_pid;
    };

    // What is mapped in one process, and enough context to read it while a
    // different process is on the vCPU.
    struct process_libs
    {
        addr_t proc_base = 0;   // task_struct
        addr_t dtb = 0;         // its page tables
        shared_so_map loaded;
        bool hooks_full = false;    // it has all the hooks it can have, which has been reported
        bool code_writable = false; // it made hooked code writable, which has been reported
        gint64 checked_at = 0;      // ... and when all its hooks were last looked after (follow_copied_pages)
        bool copied_pages = false;  // it has pages of its own where it had the file's
        bool hooks_lost = false;    // one could not follow its page, which has been reported
        std::set<vmi_pid_t> writers;    // who wrote to its hooked code through the kernel, which has been reported
        // The executable, which the dynamic linker lists without a name
        addr_t exe_start = 0;
        addr_t exe_end = 0;
        // Where the offsets of the executable's own hooks count from, 0 when
        // the list has none for it. In `loaded` under this address.
        addr_t exe_base = 0;
    };

    // A hook that could not be completed yet, either because the symbol was
    // not resolvable (ld.so may not have read the library's .dynsym at the
    // point we armed) or because the function's page was not resident.
    struct deferred_hook
    {
        const plugin_target_config_entry_t* config;
        so_path_t so_path;
        addr_t so_base;         // link_map.l_addr, to retry resolution
        addr_t proc_base;       // task_struct, ditto
        addr_t dtb;             // to test residency without the process running
        addr_t va;              // 0 until resolved
        unsigned attempts;
        std::string build_id;   // of the library, empty if unknown
    };

    // A call in progress: its arguments, read at entry, and what to report
    // with its return value.
    struct pending_call
    {
        const plugin_target_config_entry_t* config;
        so_path_t so_path;      // shared with the library's other calls and hooks
        std::vector<uint64_t> arguments;
        addr_t ret_addr;
        // The exec functions: the arguments as printed at entry. One that
        // succeeds does not return, and takes the memory they are in with it.
        std::vector<std::string> printed;

        size_t heap_bytes() const
        {
            size_t bytes = arguments.capacity() * sizeof(uint64_t) + printed.capacity() * sizeof(std::string);
            for (const auto& text : printed)
                bytes += text.capacity();
            return bytes;
        }
    };

    void on_so_discovered(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const so_view_t& so);

    // dlclose. The addresses resolved in this library are about to stop
    // meaning anything, and the range may be reused by a later mapping, so
    // the breakpoints have to come out with it.
    void on_so_removed(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const so_view_t& so);

    // mapped: its address space is still there, at its exit and not at an exec
    void on_process_reset(vmi_pid_t pid, bool mapped);

    // A process and what it runs, at exec or when taken up at startup: place
    // the hooks the list has for that file.
    void on_executable(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid,
        addr_t proc_base, addr_t dtb, const std::string& path);

    // Place what can be placed of a process's executable hooks: on pages it
    // has or the page cache holds, and for "when:" entries once the code is
    // there. No budget and no giving up, unlike the deferred library hooks: a
    // program's own function may first run minutes in, and this runs on the
    // process's page faults, not on a tick.
    void place_cold(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid);

    // The pages a fault can be about: which argument is the address depends on
    // the kernel
    struct fault_result : public PluginResult
    {
        std::array<addr_t, 2> pages{};
    };

    // handle_mm_fault of a process with cold executable hooks or on hooked code
    // that can be written, and its return, when the page is there and the
    // instruction has not run yet
    event_response_t fault_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t fault_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    // A fork: the child has the parent's libraries and executable at the same
    // addresses without an exec to announce it, and gets the parent's hooks.
    void on_fork(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t parent, vmi_pid_t child,
        addr_t child_proc_base, addr_t child_dtb);

    // A call to a hooked function: reports it at entry, or tracks it to its return
    void on_call(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const hooked_function& target);

    void print_call(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
        const plugin_target_config_entry_t& config, const std::string& so_path, addr_t ret_addr,
        const std::vector<uint64_t>& arguments, std::optional<uint64_t> return_value);
    // A call whose return is not seen (return_tracker's lost_cb)
    void print_lost_call(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const pending_call& call);
    void print_record(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
        const plugin_target_config_entry_t& config, const std::string& so_path, addr_t ret_addr,
        const std::vector<fmt::Rstr<std::string>>& fmt_args, std::optional<uint64_t> return_value);

    // Which library an address lies in, or nothing if it lies in none. Tested
    // against each library's PT_LOAD extent, so an address in the heap or in
    // an anonymous mapping above the last library is not claimed by it.
    std::optional<std::string> resolve_module(vmi_pid_t pid, addr_t addr) const;

    // Whether an address lies in a library or the executable, i.e. in code
    // mapped from a file rather than in memory written at run time (JIT code)
    bool in_mapped_file(vmi_pid_t pid, addr_t addr) const;

    // The GNU build ID of a library as a hex string, empty if it has none or it can't be read
    std::string read_build_id(drakvuf_t drakvuf, addr_t proc_base, addr_t so_base);

    /*
     * The addresses of entries in one mapping of a library, in one pass over
     * its symbol table, or none if the same file was resolved before. 0: not resolvable yet, the symbol table could not be
     * read; ~0: the library doesn't define the symbol.
     */
    std::vector<addr_t> resolve_symbols(drakvuf_t drakvuf, addr_t proc_base, addr_t dtb, addr_t so_base,
        const std::string& build_id, const std::vector<const plugin_target_config_entry_t*>& entries);

    // Returns false if the page is not resident, in which case the caller
    // should defer the hook rather than treat it as failed. Pass a physical
    // address to breakpoint that frame directly, for a page the target itself
    // has not faulted in.
    bool place_hook(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid, addr_t dtb,
        const plugin_target_config_entry_t& entry, const so_path_t& so_path,
        addr_t so_base, addr_t va, std::optional<addr_t> pa = std::nullopt);

    // Whether there is room for so many hooks more in a process, placed or
    // waiting. How many it gets is the guest's to choose: a link_map can list
    // one library a thousand times, and a fork passes all of them on.
    bool room_for_hooks(vmi_pid_t pid, size_t count) const;
    size_t hooks_of(vmi_pid_t pid) const;

    // Says that a process, or a part of it, is not followed
    void print_not_tracked(vmi_pid_t pid, const char* reason) const;

    // Find the physical frame backing a library page through some other
    // process that has it resident. Library text is file-backed and shared,
    // so any process mapping the same file maps the same frames, even though
    // each faults them in separately. The same file: the same build ID.
    //
    // Returns nothing if no other process has that page; the page cache is
    // asked next.
    std::optional<addr_t> find_shared_pa(drakvuf_t drakvuf, vmi_pid_t pid,
        const deferred_hook& target) const;

    // Whether `va` may be breakpointed as a function of the library at
    // `so_base` in the process: the two lie in mappings of the same file, by
    // the kernel's VMA list, which the process cannot write. Both addresses
    // came from the process's own link_map and .dynsym, which a sample can
    // forge under a real library's build ID; unchecked, the breakpoint went
    // wherever `va` pointed, and through find_shared_pa() into a page every
    // process maps (review L-14, 2026-11-04). Without the list (Linux 6.1
    // keeps a maple tree) only the PT_LOAD extent read at discovery bounds it.
    bool within_library(drakvuf_t drakvuf, vmi_pid_t pid, addr_t proc_base,
        addr_t so_base, addr_t va) const;

    /*
     * A breakpoint is on a page of the page cache, and a process that writes
     * to such a page has a copy of its own from then on, without breakpoints.
     * To write it has to make the page writable first, which no program does
     * with a library's code: that is said once, and for as long as such code
     * can be written its page faults are watched. The one that copies the page
     * returns before the write is done, and the hooks on the page are placed
     * again on the copy there: no call is missed.
     * A write to /proc/PID/mem or by ptrace asks for no protection. It is made
     * for the writer in __access_remote_vm, by another process or its own, and
     * the hooks are placed again where that returns.
     * Not seen is memory mapped over the library that is never given to
     * mprotect.
     */
    event_response_t mprotect_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t mprotect_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    // Places the hooks of a process in [start, start + len) again where its
    // page is another one than the breakpoint's
    void follow_copied_pages(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid, addr_t start, uint64_t len);
    // The pages in [start, start + len) with a hook of a process, or one that waits
    std::set<addr_t> hooked_pages(vmi_pid_t pid, addr_t start, uint64_t len) const;

    event_response_t remote_write_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t remote_write_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    // A write through the kernel to a process's memory, until it returns
    struct remote_write_result : public PluginResult
    {
        std::vector<vmi_pid_t> targets;     // the processes that have it
        addr_t start = 0;
        uint32_t size = 0;
    };

    // The call that takes the right to write away, until it returns
    struct protect_result : public PluginResult
    {
        addr_t start = 0;
        uint64_t len = 0;
    };

    // Remove the hooks of a process accepted by drop, and the breakpoints
    // with them once no process has a hook on them.
    template<typename Drop>
    void drop_hooks(vmi_pid_t pid, Drop drop);

    // Retry whatever could not be completed earlier, at most budget hooks.
    // Resolution and trap insertion both go through the target's own page
    // tables, so this does not require that process to be the one running.
    void flush_deferred(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid, unsigned& budget);

    // Drives the retries: without it a process whose every symbol failed
    // would never hook anything, having no hook left to fire.
    event_response_t cr3_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    static event_response_t function_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    wanted_so_hooks_t wanted_hooks;

    // What the list has gained while running, a set per time it grew. Each is
    // filled before it is put here and never touched again: hooks point at
    // their entries, and the return callback reads them on other threads.
    std::deque<std::unique_ptr<wanted_so_hooks_t>> added_hooks;
    hook_list_tail list_tail;
    bool print_no_addr = false;

    executables_t executables;

    // Says where a process's executable is: what a hook's offset counts from.
    // A second run's hooks are worked out from this run's memory with it
    // (sandboxd/stagehints.py).
    void print_executable(vmi_pid_t pid, const executable& exe, vmi_pid_t parent = 0) const;

    // The entries every set has for a file
    void visit_wanted(const std::string& path,
        const std::function<void(const plugin_target_config_entry_t&)>& visitor) const;

    // Take up what the list has gained, and place it in the executables
    // already running that it names
    void reload_hooks(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

    // Place entries (by offset) in a process's executable
    void hook_executable(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_pid_t pid,
        const executable& exe, const std::vector<const plugin_target_config_entry_t*>& entries);
    std::unique_ptr<dl_rendezvous> rendezvous;

    std::unordered_map<addr_t, pa_hook> pa_hooks;   // key: physical address

    // Which (pid, va) pairs are already hooked, to avoid placing a second
    // hook on one.
    std::set<std::pair<vmi_pid_t, addr_t>> hooked_keys;

    std::map<vmi_pid_t, std::vector<deferred_hook>> deferred;

    // Hooks in executables that could not be placed yet: the page is neither
    // the process's nor in the page cache, or a "when:" entry's code is not
    // there. Apart from `deferred`: nothing else maps a sample's file, so there
    // is no other process to reach the frame through, and the page arrives when
    // the program first runs something on it -- which the fault hook waits for.
    std::map<vmi_pid_t, std::vector<deferred_hook>> cold;
    // The pages of hooked code that a process made writable and did not take
    // the right from again. No ordinary program has any.
    std::map<vmi_pid_t, std::set<addr_t>> writable_code;
    // Held only while something is cold or hooked code can be written: it
    // fires on every page fault of the guest
    std::unique_ptr<libhook::SyscallHook> fault_hook;
    void hold_fault_hook();
    // The faults being waited out, by (pid, tid)
    std::map<std::pair<vmi_pid_t, uint32_t>, std::unique_ptr<libhook::ReturnHook>> fault_returns;
    std::map<std::pair<vmi_pid_t, uint32_t>, std::unique_ptr<libhook::ReturnHook>> protect_returns;
    std::map<std::pair<vmi_pid_t, uint32_t>, std::unique_ptr<libhook::ReturnHook>> remote_returns;
    // When the retry tick last looked up symbols for a process, which is the expensive part
    std::map<vmi_pid_t, gint64> last_resolve;
    // The process the retry tick goes on with, so a long list is worked through in turns
    vmi_pid_t next_deferred = 0;

    // What every tracked process has mapped, so an address can be attributed
    // back to the library it lies in, and so a library's pages can be reached
    // through a process that has them resident.
    std::map<vmi_pid_t, process_libs> libs;

    // Symbol offsets from the load address per file, so every other mapping of
    // it skips the symbol table: by GNU build ID and the physical page its
    // headers are on. 0: not defined there.
    std::map<std::pair<std::string, addr_t>, std::map<const plugin_target_config_entry_t*, addr_t>> symbol_offsets;

    // The calls in progress, matched to their returns
    return_tracker<pending_call> returns;

    bool no_retval;

    // stop_impl() is retried until it succeeds, so the summary is guarded
    // rather than logged once per attempt.
    bool stats_logged = false;

    // Held only while something is deferred; a CR3 hook fires on every
    // context switch.
    std::unique_ptr<libhook::Cr3Hook> cr3_hook;

    std::unique_ptr<libhook::SyscallHook> mprotect_hook;
    std::unique_ptr<libhook::SyscallHook> remote_write_hook;
    addr_t task_mm = 0;         // task_struct.mm

#ifdef DRAKVUF_DEBUG
    // Debug builds: the pages return breakpoints were placed on, to match the
    // pages libdrakvuf copies again after guest writes (see trap_stats.c)
    struct return_page
    {
        vmi_pid_t pid;          // the first call returning there
        addr_t va;
        std::string where;      // library, executable or anonymous memory
        bool transient;
        uint64_t calls;
    };
    std::map<addr_t, return_page> return_pages;   // key: physical page
    void count_return_page(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t ret_addr, bool transient);
    void print_return_pages() const;

#endif
};

#endif