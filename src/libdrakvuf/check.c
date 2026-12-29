#include "check_guest.h"
#include "win.h"
#include "win-offsets.h"
#include "linux.h"
#include "linux-offsets.h"
#include "linux-exports.h"

#include <check.h>

static unsigned hits;

static event_response_t trap_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    hits++;
    return VMI_EVENT_RESPONSE_NONE;
}

static drakvuf_t engine_start(void)
{
    guest_reset();
    drakvuf_t drakvuf = g_new0(struct drakvuf, 1);
    g_rec_mutex_init(&drakvuf->vmi_lock);
    g_mutex_init(&drakvuf->serial_cb_lock);
    ck_assert(init_vmi(drakvuf, false));
    return drakvuf;
}

static void engine_stop(drakvuf_t drakvuf)
{
    close_vmi(drakvuf);
    ck_assert_uint_eq(guest.populated, 0);
    g_rec_mutex_clear(&drakvuf->vmi_lock);
    g_mutex_clear(&drakvuf->serial_cb_lock);
    g_free(drakvuf);
}

static drakvuf_trap_t breakpoint_trap(void)
{
    drakvuf_trap_t trap = { .type = BREAKPOINT, .cb = trap_cb, .ttl = UNLIMITED_TTL };
    return trap;
}

/*
 * The guest chooses how many of its pages get a breakpoint, one after the other: each needs a page of the
 * host for its shadow copy. Past the limit the page of one without breakpoints is used again, so that all of
 * them are still placed.
 */
START_TEST(test_shadow_pages_are_bounded)
{
    drakvuf_t drakvuf = engine_start();
    const unsigned pages = 40000, before = guest.populated;
    drakvuf_trap_t kept = breakpoint_trap();
    const addr_t kept_pa = (1 << 12) + 5;

    ck_assert(inject_trap_pa(drakvuf, &kept, kept_pa));
    for (unsigned gfn = 2; gfn < pages; gfn++)
    {
        drakvuf_trap_t trap = breakpoint_trap();
        const addr_t pa = ((addr_t)gfn << 12) + (gfn & 0xfff);

        ck_assert(inject_trap_pa(drakvuf, &trap, pa));
        ck_assert_uint_eq(guest_executes(drakvuf->altp2m_idx, pa), TRAP);
        ck_assert_uint_eq(guest_executes(drakvuf->altp2m_idx, pa ^ 1), gfn & 0x7f);
        remove_trap(drakvuf, &trap);
        ck_assert_uint_eq(guest_executes(drakvuf->altp2m_idx, pa), gfn & 0x7f);
    }
    ck_assert_uint_le(guest.populated - before, 16384);
    ck_assert_uint_eq(guest_executes(drakvuf->altp2m_idx, kept_pa), TRAP);
    ck_assert_int_eq(drakvuf->interrupted, 0);
    engine_stop(drakvuf);
}
END_TEST

// All of them in use at once: the next page gets none and the engine says so, until one is free again
START_TEST(test_breakpoints_on_more_pages_are_refused)
{
    drakvuf_t drakvuf = engine_start();
    const unsigned limit = 16384;
    drakvuf_trap_t* traps = g_new0(drakvuf_trap_t, limit + 1);

    for (unsigned i = 0; i <= limit; i++)
    {
        traps[i] = breakpoint_trap();
        ck_assert(inject_trap_pa(drakvuf, &traps[i], (addr_t)(i + 1) << 12) == (i < limit));
    }
    ck_assert(drakvuf->refused_breakpoints == 1);

    // Another one on a page that has its copy takes nothing
    drakvuf_trap_t same_page = breakpoint_trap();
    ck_assert(inject_trap_pa(drakvuf, &same_page, (1 << 12) + 8));

    remove_trap(drakvuf, &traps[7]);
    ck_assert(inject_trap_pa(drakvuf, &traps[limit], (addr_t)(limit + 1) << 12));
    ck_assert_uint_eq(guest_executes(drakvuf->altp2m_idx, (addr_t)(limit + 1) << 12), TRAP);
    ck_assert_uint_eq(guest_executes(drakvuf->altp2m_idx, 8 << 12), 8);
    engine_stop(drakvuf);
    g_free(traps);
}
END_TEST

// A page table entry can name any frame: one without memory, or one of the pages added for the breakpoints
START_TEST(test_no_page_for_a_frame_that_has_no_memory)
{
    drakvuf_t drakvuf = engine_start();
    drakvuf_trap_t trap = breakpoint_trap();

    ck_assert(inject_trap_pa(drakvuf, &trap, 1 << 12));
    const unsigned before = guest.populated;
    drakvuf_trap_t others[100];
    for (unsigned i = 0; i < G_N_ELEMENTS(others); i++)
    {
        others[i] = breakpoint_trap();
        g_hash_table_add(guest.no_memory, GSIZE_TO_POINTER(0x1000 + i));
        ck_assert(!inject_trap_pa(drakvuf, &others[i], (addr_t)(0x1000 + i) << 12));
        ck_assert(!inject_trap_pa(drakvuf, &others[i], (addr_t)(drakvuf->sink_page_gfn + i) << 12));
    }
    ck_assert_uint_eq(guest.populated, before);
    ck_assert_uint_eq(guest_executes(drakvuf->altp2m_idx, 1 << 12), TRAP);
    ck_assert_int_eq(drakvuf->interrupted, 0);
    engine_stop(drakvuf);
}
END_TEST

static bool loop_ends(drakvuf_t drakvuf, void* rounds)
{
    return drakvuf_is_interrupted(drakvuf) || !(*(int*)rounds)--;
}

static int trace_for(drakvuf_t drakvuf, int rounds)
{
    drakvuf_loop(drakvuf, loop_ends, &rounds);
    return drakvuf_is_interrupted(drakvuf);
}

// The shadow pages are frames of the guest: when its kernel gives one back, Xen empties the views. No breakpoint is
// left then, and the trace is not a whole one
START_TEST(test_views_the_guest_emptied_end_the_trace)
{
    drakvuf_t drakvuf = engine_start();
    drakvuf_trap_t trap = breakpoint_trap();
    ck_assert(inject_trap_pa(drakvuf, &trap, 5 << 12));
    const addr_t shadow = drakvuf->max_gpfn;

    ck_assert_int_eq(trace_for(drakvuf, 2), 0);
    guest_gives_back(0x100);    // one of its own, which is in no view's range
    ck_assert_int_eq(trace_for(drakvuf, 0), 0);
    ck_assert_uint_eq(guest_executes(drakvuf->altp2m_idx, 5 << 12), TRAP);

    // At the end of the trace, and while it runs, which ends it
    guest_gives_back(shadow);
    ck_assert_uint_eq(guest_executes(drakvuf->altp2m_idx, 5 << 12), 5);
    ck_assert_int_eq(trace_for(drakvuf, 0), -1);
    engine_stop(drakvuf);

    drakvuf = engine_start();
    ck_assert(inject_trap_pa(drakvuf, &trap, 5 << 12));
    guest_gives_back(drakvuf->max_gpfn);
    // It touched the page since: the page is in the view again, as the guest has it
    vmi_set_mem_event(drakvuf->vmi, drakvuf->sink_page_gfn, VMI_MEMACCESS_N, drakvuf->altp2m_idx);
    ck_assert_int_eq(trace_for(drakvuf, 5), -1);
    engine_stop(drakvuf);

    // Where the rights cannot be read, nothing is taken for that
    guest_reset();
    drakvuf = g_new0(struct drakvuf, 1);
    g_rec_mutex_init(&drakvuf->vmi_lock);
    g_mutex_init(&drakvuf->serial_cb_lock);
    guest.access_not_told = true;
    ck_assert(init_vmi(drakvuf, false));
    ck_assert(inject_trap_pa(drakvuf, &trap, 5 << 12));
    ck_assert_int_eq(trace_for(drakvuf, 2), 0);
    engine_stop(drakvuf);
}
END_TEST

// The guest runs an INT3 with prefixes, length bytes in all, that starts at gla in the frame gfn. Returns "reinject"
static int guest_runs_int3(addr_t gfn, addr_t gla, uint32_t length)
{
    x86_registers_t regs = { .rip = gla };
    vmi_event_t event = *guest.int3;

    event.x86_regs = &regs;
    event.interrupt_event.gfn = gfn;
    event.interrupt_event.gla = gla;
    event.interrupt_event.offset = gla & 0xfff;
    event.interrupt_event.insn_length = length;
    event.interrupt_event.reinject = -1;
    event.callback((vmi_instance_t)&guest, &event);
    return event.interrupt_event.reinject;
}

// Whatever INT3 the guest runs, wherever it lies, is answered and does not end the trace
START_TEST(test_int3_of_the_guest_does_not_end_the_trace)
{
    drakvuf_t drakvuf = engine_start();
    uint8_t int3 = TRAP;

    // 66 CC over the end of a page. The next frame has no memory, the next page is somewhere else
    g_hash_table_add(guest.no_memory, GSIZE_TO_POINTER(0x201));
    guest.cr3_va = 0x401000;
    guest.cr3_pa = 0x300 << 12;
    frame_write(guest.cr3_pa, 1, &int3);
    ck_assert_int_eq(guest_runs_int3(0x200, 0x400fff, 2), 1);
    ck_assert_int_eq(drakvuf->interrupted, 0);

    // The same onto a function that has a breakpoint
    drakvuf_trap_t trap = breakpoint_trap();
    uint8_t code = 0x55;
    frame_write(guest.cr3_pa, 1, &code);
    ck_assert(inject_trap_pa(drakvuf, &trap, guest.cr3_pa));
    hits = 0;
    ck_assert_int_eq(guest_runs_int3(0x200, 0x400fff, 2), 0);
    ck_assert_uint_eq(hits, 1);

    // In a frame that cannot be read; in a page unmapped since, or whose second page is: it runs again and faults
    ck_assert_int_eq(guest_runs_int3(0x201, 0x500010, 1), 1);
    ck_assert_int_eq(guest_runs_int3(~(addr_t)0, 0x500010, 1), 0);
    ck_assert_int_eq(guest_runs_int3(0x200, 0x600fff, 2), 0);
    ck_assert_int_eq(drakvuf->interrupted, 0);
    ck_assert_uint_eq(hits, 1);
    engine_stop(drakvuf);
}
END_TEST

// For the functions that only read the guest's structures: no traps, and every offset 0 until the test sets it
static drakvuf_t reader_start(void)
{
    guest_reset();
    drakvuf_t drakvuf = g_new0(struct drakvuf, 1);
    g_rec_mutex_init(&drakvuf->vmi_lock);
    drakvuf->vmi = (vmi_instance_t)&guest;
    drakvuf->offsets = g_new0(addr_t, (int)__WIN_OFFSETS_MAX + (int)__LINUX_OFFSETS_MAX);
    drakvuf->sizes = g_new0(addr_t, __WIN_SIZES_MAX);
    drakvuf->bitfields = g_new0(struct bitfield, __WIN_BITFIELDS_MAX);
    return drakvuf;
}

static void reader_stop(drakvuf_t drakvuf)
{
    ck_assert(guest.reads < guest.reads_max);
    g_rec_mutex_clear(&drakvuf->vmi_lock);
    g_free(drakvuf->offsets);
    g_free(drakvuf->sizes);
    g_free(drakvuf->bitfields);
    g_free(drakvuf);
}

// Three processes or threads at 0x1000, 0x2000 and 0x3000: an ID, a state, and the entry of the list they are in
#define ENTRY(i) (((i) + 1) * 0x1000 + 16)
static uint64_t entries[3][3];

static void guest_list(addr_t after_the_last)
{
    guest.reads = guest.n_blocks = 0;
    for (int i = 0; i < 3; i++)
    {
        entries[i][0] = i + 1;
        entries[i][1] = 5;
        entries[i][2] = i < 2 ? ENTRY(i + 1) : after_the_last;
        guest_map((i + 1) * 0x1000, entries[i], sizeof(entries[i]));
    }
}

static void count_process(drakvuf_t drakvuf, addr_t process, void* count)
{
    ++*(unsigned*)count;
}

static const addr_t endless[] = { ENTRY(2), ENTRY(1) }; // the last entry again, and a ring without the head

START_TEST(test_lists_of_windows_end)
{
    drakvuf_t drakvuf = reader_start();
    addr_t process = 0;
    bool suspended = false;
    unsigned n = 0;

    drakvuf->offsets[EPROCESS_TASKS] = drakvuf->offsets[ETHREAD_THREADLISTENTRY] = 16;
    drakvuf->offsets[EPROCESS_LISTTHREADHEAD] = 16;
    drakvuf->offsets[KTHREAD_STATE] = 8;
    guest.ksym = 0x1000;

    guest_list(ENTRY(0));
    ck_assert(win_find_eprocess(drakvuf, 2, NULL, &process) && process == 0x2000);
    ck_assert(!win_find_eprocess(drakvuf, 77, NULL, &process));
    // The list of threads begins behind the head
    ck_assert(win_is_process_suspended(drakvuf, 0x3000, &suspended) && suspended);

    for (size_t i = 0; i < G_N_ELEMENTS(endless); i++)
    {
        guest_list(endless[i]);
        ck_assert(win_find_eprocess(drakvuf, 2, NULL, &process) && process == 0x2000);
        ck_assert(!win_find_eprocess(drakvuf, 77, NULL, &process));
        ck_assert(guest.reads < guest.reads_max);

        guest_list(endless[i]);
        ck_assert(!win_enumerate_processes(drakvuf, count_process, &n));
        ck_assert(guest.reads < guest.reads_max);
    }

    guest_list(ENTRY(2));
    ck_assert(!win_is_process_suspended(drakvuf, 0x1000, &suspended));
    ck_assert(guest.reads < guest.reads_max);
    guest_list(ENTRY(2));
    GHashTable* threads = win_enum_threads(drakvuf, 0x1000);
    ck_assert(threads != NULL);
    g_hash_table_destroy(threads);
    reader_stop(drakvuf);
}
END_TEST

static bool count_mmvad(drakvuf_t drakvuf, mmvad_info_t* mmvad, void* count)
{
    ++*(unsigned*)count;
    return false;
}

// The nodes at 0x2000, 0x3000 and 0x4000, with the VPNs 2, 1 and 3; the root is the first one
START_TEST(test_memory_map_of_a_process_ends)
{
    static uint64_t nodes[3][5];    // left, right, first and last VPN, flags
    static const uint64_t vpns[] = { 2, 1, 3 };
    drakvuf_t drakvuf = reader_start();
    unsigned n = 0;

    drakvuf->pm = VMI_PM_IA32E;
    drakvuf->offsets[EPROCESS_VADROOT] = 0x1000;
    drakvuf->offsets[MMVAD_RIGHT_CHILD] = 8;
    drakvuf->offsets[MMVAD_STARTING_VPN] = 16;
    drakvuf->offsets[MMVAD_ENDING_VPN] = 24;
    drakvuf->offsets[MMVAD_FLAGS] = 32;
    for (int i = 0; i < 3; i++)
    {
        nodes[i][2] = nodes[i][3] = vpns[i];
        // With what is before it: the tag of the pool, of no kind that has a file
        guest_map(0x2000 + i * 0x1000 - 16, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16);
        guest_map(0x2000 + i * 0x1000, nodes[i], sizeof(nodes[i]));
    }
    nodes[0][0] = 0x3000;
    nodes[0][1] = 0x4000;
    ck_assert(!win_traverse_mmvad(drakvuf, 0x1000, count_mmvad, &n));
    ck_assert_uint_eq(n, 3);

    // Every child is the root: one path without an end, and two ways on at each step of it
    guest.reads_max = 20000000;
    for (int i = 0; i < 3; i++)
        nodes[i][0] = nodes[i][1] = 0x2000;
    guest.reads = n = 0;
    ck_assert(!win_traverse_mmvad(drakvuf, 0x1000, count_mmvad, &n));
    ck_assert_uint_le(n, 1 << 20);
    ck_assert(guest.reads < guest.reads_max);

    // The root without VPNs has only a right child, which is itself
    nodes[0][2] = nodes[0][3] = 0;
    guest.reads = n = 0;
    ck_assert(!win_traverse_mmvad(drakvuf, 0x1000, count_mmvad, &n));
    ck_assert_uint_le(guest.reads, 1000);
    ck_assert_uint_eq(n, 0);
    reader_stop(drakvuf);
}
END_TEST

static void count_object(drakvuf_t drakvuf, const object_info_t* object, void* count)
{
    ++*(unsigned*)count;
}

// One entry at the head of a directory whose object cannot be read does not hide the others in it
START_TEST(test_directory_with_an_object_that_cannot_be_read)
{
    enum { ROOT = 0x1000, SUB = 0x2008, DRIVER = 0x3008, NOTHING = 0x666000, LINKS = 0x4000, TYPES = 0x5000 };
    static uint64_t root[37], sub[1 + 37] = { 1 };                  // the index of its type is before an object
    static const uint64_t driver[] = { 2 }, types[] = { 0, 0x6000, 0x6100 };
    static const uint16_t directory_type[] = u"Directory", driver_type[] = u"Driver\0\0";
    static const uint64_t links[][2] =                              // ChainLink, Object
    {
        { LINKS + 16, NOTHING }, { 0, DRIVER }, { LINKS + 48, 0 }, { 0, SUB }, { LINKS + 80, NOTHING }, { 0, DRIVER }
    };
    drakvuf_t drakvuf = reader_start();
    unsigned n = 0;

    drakvuf->address_width = 8;
    drakvuf->sizes[OBJECT_HEADER] = 16;
    drakvuf->offsets[OBJECT_DIRECTORY_ENTRY_OBJECT] = 8;
    drakvuf->ob_type_table = TYPES;
    guest.ksym = ROOT;
    guest.unicode_length = 18;
    root[0] = LINKS;
    root[36] = LINKS + 32;
    sub[1 + 7] = LINKS + 64;
    guest_map(ROOT, root, sizeof(root));
    guest_map(SUB - 8, sub, sizeof(sub));
    guest_map(DRIVER - 8, driver, sizeof(driver));
    guest_map(LINKS, links, sizeof(links));
    guest_map(TYPES, types, sizeof(types));
    guest_map(0x6000, directory_type, 18);
    guest_map(0x6100, driver_type, 18);
    ck_assert(win_enumerate_object_directory(drakvuf, count_object, &n));
    ck_assert_uint_eq(n, 3);
    reader_stop(drakvuf);
}
END_TEST

// A driver took the process out of the list of processes: what the kernel's objects say of it is all there still
START_TEST(test_wow64_thread_of_a_process_in_no_list)
{
    static const uint64_t thread[] = { 0x3000, 0x2000 };            // Teb, Process
    static const uint64_t process[] = { 0x4000, 0x1aa000, 77 };     // Wow64Process, DirectoryTableBase, UniqueProcessId
    static const uint64_t teb[] = { 0, 0x5000 };                    // TlsSlots
    drakvuf_t drakvuf = reader_start();
    addr_t wow_ctx = 0;

    drakvuf->offsets[KTHREAD_PROCESS] = 8;
    drakvuf->offsets[EPROCESS_PDBASE] = 8;
    drakvuf->offsets[EPROCESS_PID] = 16;
    guest_map(0x1000, thread, sizeof(thread));
    guest_map(0x2000, process, sizeof(process));
    guest_map(0x3000, teb, sizeof(teb));
    ck_assert(win_get_wow_context(drakvuf, 0x1000, &wow_ctx));
    ck_assert_uint_eq(wow_ctx & ~0xfffULL, 0x5000);
    ck_assert_uint_eq(guest.dtb, 0x1aa000);
    reader_stop(drakvuf);
}
END_TEST

static privilege_mode_t caller_mode;
static bool mode_of_the_caller(drakvuf_t drakvuf, drakvuf_trap_info_t* info, privilege_mode_t* mode)
{
    *mode = caller_mode;
    return true;
}

static bool the_system_process(drakvuf_t drakvuf, vmi_pid_t pid, const char* name, addr_t* process)
{
    *process = 0x11000;
    return pid == 4;
}

// What the kernel refuses is no handle: one of its own from user mode, and one past the end of the table
START_TEST(test_handles_the_kernel_refuses)
{
    enum { TABLECODE = 0, NEXT = 0x5c, KERNEL_HANDLE = 0x80000004 };
    static uint64_t object_table[2] = { 0x20000, 0x21000 };         // of the caller, and of the System process
    static const uint64_t tables[2] = { 0x30000, 0x31000 };         // their TableCode
    static const uint32_t next = 16;
    static const uint64_t entries_of[2][8] = { { 0, 0x100, 0x200, 0x300, 0x400, 0x500 }, { 0, 0x900 } };
    drakvuf_t drakvuf = reader_start();
    drakvuf_trap_info_t info = { 0 };

    drakvuf->sizes[HANDLE_TABLE_ENTRY] = 8;
    drakvuf->offsets[HANDLE_TABLE_NEXTHANDLENEEDINGPOOL] = NEXT;
    drakvuf->osi.get_current_thread_previous_mode = mode_of_the_caller;
    drakvuf->osi.find_process = the_system_process;
    for (int i = 0; i < 2; i++)
    {
        guest_map(0x10000 + i * 0x1000, &object_table[i], 8);
        guest_map(object_table[i] + TABLECODE, &tables[i], 8);
        guest_map(object_table[i] + NEXT, &next, 4);
        guest_map(tables[i], entries_of[i], sizeof(entries_of[i]));
    }

    caller_mode = USER_MODE;
    ck_assert_uint_eq(drakvuf_get_obj_by_caller_handle(drakvuf, &info, 0x10000, 4), 0x100);
    ck_assert_uint_eq(drakvuf_get_obj_by_caller_handle(drakvuf, &info, 0x10000, 12 + 3), 0x300);
    ck_assert_uint_eq(drakvuf_get_obj_by_caller_handle(drakvuf, &info, 0x10000, 16), 0);
    ck_assert_uint_eq(drakvuf_get_obj_by_caller_handle(drakvuf, &info, 0x10000, KERNEL_HANDLE), 0);
    caller_mode = KERNEL_MODE;
    ck_assert_uint_eq(drakvuf_get_obj_by_caller_handle(drakvuf, &info, 0x10000, KERNEL_HANDLE), 0x900);
    ck_assert_uint_eq(drakvuf_get_obj_by_caller_handle(drakvuf, &info, 0x10000, 0xffffffff80000004), 0x900);
    ck_assert_uint_eq(drakvuf_get_obj_by_handle(drakvuf, 0x10000, 16), 0);

    // A profile that does not say where the table ends
    drakvuf->offsets[HANDLE_TABLE_NEXTHANDLENEEDINGPOOL] = 0;
    ck_assert_uint_eq(drakvuf_get_obj_by_handle(drakvuf, 0x10000, 16), 0x400);
    reader_stop(drakvuf);
}
END_TEST

// The process of a handle is the object it names, wherever the lists of processes lead
START_TEST(test_process_of_a_handle)
{
    static const uint64_t caller[] = { 0x10008, 0x20000 };          // ObjectTable, TableCode
    static const uint64_t table[] = { 0, 0x30000, 0x31000, 0x32000 };   // of the handles 0, 4, 8 and 12
    // Header; type, then DirectoryTableBase of a process, something in a file, and the TID of a thread
    static const uint64_t objects[][3] = { { 0, 3, 0x1aa000 }, { 0, 5, 0 }, { 0, 6, 0x99 } };
    drakvuf_t drakvuf = reader_start();
    x86_registers_t regs = { .cr3 = 0x1000 };
    drakvuf_trap_info_t info = { .regs = &regs, .proc_data.base_addr = 0x10000, .attached_proc_data.base_addr = 0x10000 };
    addr_t process = 0, dtb = 0;

    drakvuf->sizes[HANDLE_TABLE_ENTRY] = 8;
    drakvuf->offsets[OBJECT_HEADER_BODY] = 8;
    drakvuf->offsets[EPROCESS_PDBASE] = 8;
    drakvuf->osi.get_process_from_handle = win_get_process_from_handle;
    drakvuf->osi.get_process_dtb = win_get_process_dtb;
    guest_map(0x10000, caller, sizeof(caller));
    guest_map(0x20000, table, sizeof(table));
    guest_map(0x30000, objects[0], sizeof(objects[0]));
    guest_map(0x31000, objects[1], sizeof(objects[1]));
    guest_map(0x32000, objects[2], sizeof(objects[2]));

    ck_assert(drakvuf_get_process_by_handle(drakvuf, &info, 4, &process, &dtb));
    ck_assert_uint_eq(process, 0x30008);
    ck_assert_uint_eq(dtb, 0x1aa000);
    // Its PID, and no thread; what the bytes of an object of another kind say is neither
    vmi_pid_t pid = 0;
    uint32_t tid = 0;
    drakvuf->osi.get_process_pid = win_get_process_pid;
    drakvuf->offsets[EPROCESS_PID] = drakvuf->offsets[CLIENT_ID_UNIQUETHREAD] = 8;
    ck_assert(win_get_pid_from_handle(drakvuf, &info, 4, &pid));
    ck_assert(!win_get_tid_from_handle(drakvuf, &info, 4, &tid));
    ck_assert(!win_get_pid_from_handle(drakvuf, &info, 8, &pid));
    ck_assert(!win_get_tid_from_handle(drakvuf, &info, 8, &tid));
    ck_assert(win_get_tid_from_handle(drakvuf, &info, 12, &tid) && tid == 0x99);

    // One of a file, one of nothing, and the caller itself
    ck_assert(!drakvuf_get_process_by_handle(drakvuf, &info, 8, &process, &dtb));
    ck_assert(!drakvuf_get_process_by_handle(drakvuf, &info, 0x4000, &process, &dtb));
    ck_assert(drakvuf_get_process_by_handle(drakvuf, &info, ~0ULL, &process, &dtb));
    ck_assert_uint_eq(process, 0x10000);
    ck_assert_uint_eq(dtb, 0x1000);
    reader_stop(drakvuf);
}
END_TEST

START_TEST(test_list_of_linux_ends)
{
    drakvuf_t drakvuf = reader_start();
    unsigned n = 0;

    drakvuf->offsets[TASK_STRUCT_TASKS] = 16;
    drakvuf->kernbase = 0x1000;
    guest_list(ENTRY(0));
    ck_assert(linux_enumerate_processes(drakvuf, count_process, &n));
    ck_assert_uint_eq(n, 3);
    for (size_t i = 0; i < G_N_ELEMENTS(endless); i++)
    {
        guest_list(endless[i]);
        ck_assert(!linux_enumerate_processes(drakvuf, count_process, &n));
        ck_assert(guest.reads < guest.reads_max);
    }
    reader_stop(drakvuf);
}
END_TEST

// Directories whose parents are each other, with a name as long as the guest likes
START_TEST(test_path_of_a_file_is_bounded)
{
    static const uint64_t dentries[] = { 0x1010, 0x20000, 0x1000, 0x20000 };   // d_parent, d_name.name
    static char name[100000];
    drakvuf_t drakvuf = reader_start();
    GString* b = g_string_new(NULL);

    drakvuf->offsets[DENTRY_D_PARENT] = 0;
    drakvuf->offsets[DENTRY_D_NAME] = 8;
    drakvuf->offsets[QSTR_NAME] = 0;
    memset(name, 'a', sizeof(name) - 1);
    guest_map(0x1000, dentries, sizeof(dentries));
    guest_map(0x20000, name, sizeof(name));
    char* path = linux_get_filepath_from_dentry(drakvuf, 0x1000);
    ck_assert(path && g_str_has_prefix(path, "[cut by DRAKVUF]/a"));
    ck_assert_uint_lt(strlen(path), 2 * sizeof(name));
    g_free(path);
    ck_assert(!linux_prepend_path(drakvuf, 0x1000, 0, 0, 0, b));
    ck_assert_uint_lt(b->len, 2 * sizeof(name));

    // Names a filesystem can have are all there, to the last step
    memset(name, 0, sizeof(name));
    memset(name, 'b', 255);
    path = linux_get_filepath_from_dentry(drakvuf, 0x1000);
    ck_assert_uint_eq(strlen(path), strlen("[cut by DRAKVUF]") + 256 * 256);
    g_free(path);
    g_string_free(b, TRUE);
    reader_stop(drakvuf);
}
END_TEST

// Directories in one another: dentry i is at DENTRY(i), its parent the next one, the last is the root of the mount
#define DENTRY(i) (0x100000 + (i) * sizeof(dentries[0]))
static struct
{
    uint64_t parent, name;
    char text[24];
} dentries[300];
static uint64_t mount[] = { 0, 0, 0 };  // mnt_parent, mnt_mountpoint, mnt.mnt_root
static uint64_t file_path[] = { 0x200010, 0x100000 };   // f_path: mnt, dentry

static void guest_directories(unsigned n, const char* const* names, unsigned n_names)
{
    for (unsigned i = 0; i < n; i++)
    {
        dentries[i].parent = DENTRY(i + 1 < n ? i + 1 : i);
        dentries[i].name = DENTRY(i) + 16;
        g_strlcpy(dentries[i].text, i < n_names ? names[i] : "a", sizeof(dentries[i].text));
    }
    mount[0] = 0x200000;
    mount[2] = DENTRY(n - 1);
}

static drakvuf_t dentries_start(void)
{
    drakvuf_t drakvuf = reader_start();
    drakvuf->offsets[DENTRY_D_NAME] = 8;
    drakvuf->offsets[MOUNT_MNT] = 16;
    drakvuf->offsets[MOUNT_MNT_PARENT] = 0x40; // not 0, which is "not in the profile"
    drakvuf->offsets[MOUNT_MNT_MOUNTPOINT] = 0x48;
    drakvuf->offsets[PATH_DENTRY] = 8;
    guest_map(0x100000, dentries, sizeof(dentries));
    guest_map(0x200000 + 16, &mount[2], 8);
    guest_map(0x200000 + 0x40, mount, 16);
    guest_map(0x300000, file_path, sizeof(file_path));
    return drakvuf;
}

// A path that is not whole is no other file's: where the names walked begin is for whoever made the directories to choose
START_TEST(test_path_without_its_beginning_says_so)
{
    static const char* const program[] = { "dpkg", "bin" };
    static const char cut[] = "[cut by DRAKVUF]/";
    drakvuf_t drakvuf = dentries_start();

    guest_directories(3, program, 2);
    char* path = linux_get_filepath_from_path(drakvuf, 0x300000);
    ck_assert_str_eq(path, "/bin/dpkg");
    g_free(path);
    path = linux_get_filepath_from_dentry(drakvuf, DENTRY(0));
    ck_assert_str_eq(path, "/bin/dpkg");
    g_free(path);

    guest_directories(250, program, 2);
    path = linux_get_filepath_from_path(drakvuf, 0x300000);
    ck_assert(path[0] == '/' && g_str_has_suffix(path, "/a/bin/dpkg"));
    ck_assert_uint_eq(strlen(path), 247 * strlen("/a") + strlen("/bin/dpkg"));
    g_free(path);

    // /tmp/x/../usr/a/../a/bin/dpkg, with "usr" where the walk stops
    guest_directories(290, program, 2);
    strcpy(dentries[255].text, "usr");
    path = linux_get_filepath_from_path(drakvuf, 0x300000);
    ck_assert(g_str_has_prefix(path, "[cut by DRAKVUF]/usr/a/"));
    g_free(path);
    path = linux_get_filepath_from_dentry(drakvuf, DENTRY(0));
    ck_assert(g_str_has_prefix(path, "[cut by DRAKVUF]/usr/a/"));
    g_free(path);

    // A name on the way that cannot be read
    guest_directories(5, program, 2);
    dentries[2].name = 0x666000;
    path = linux_get_filepath_from_path(drakvuf, 0x300000);
    ck_assert(g_str_has_prefix(path, cut) && !strcmp(path + strlen(cut), "bin/dpkg"));
    g_free(path);
    path = linux_get_filepath_from_dentry(drakvuf, DENTRY(0));
    ck_assert(g_str_has_prefix(path, cut) && !strcmp(path + strlen(cut), "bin/dpkg"));
    g_free(path);
    reader_stop(drakvuf);
}
END_TEST

// Its dentry is in no directory: the kernel's name for it is what tells that a program was run from memory
START_TEST(test_path_of_a_memfd)
{
    static const char* const memfd[] = { "memfd:payload" }, *const socket[] = { "TCP" };
    drakvuf_t drakvuf = dentries_start();

    guest_directories(1, memfd, 1);
    mount[2] = DENTRY(7);
    char* path = linux_get_filepath_from_path(drakvuf, 0x300000);
    ck_assert_str_eq(path, "/memfd:payload (deleted)");
    g_free(path);
    path = linux_get_filepath_from_dentry(drakvuf, DENTRY(0));
    ck_assert_str_eq(path, "/memfd:payload (deleted)");
    g_free(path);

    // A file of that name in a directory, and what else is in no directory
    guest_directories(2, memfd, 1);
    path = linux_get_filepath_from_path(drakvuf, 0x300000);
    ck_assert_str_eq(path, "/memfd:payload");
    g_free(path);
    guest_directories(1, socket, 1);
    mount[2] = DENTRY(7);
    path = linux_get_filepath_from_path(drakvuf, 0x300000);
    ck_assert_str_eq(path, "");
    g_free(path);
    reader_stop(drakvuf);
}
END_TEST

// A process at 0x10000 whose handle 4 is the key whose control block is kcbs[0], and each key's parent the next one
static struct
{
    uint64_t name, parent, flags;
} kcbs[4];
static struct
{
    uint64_t compressed;
    uint16_t length;
    uint8_t name[1022];
} names[4];
#define KCB(i) (0x30000 + (i) * sizeof(kcbs[0]))

static void guest_key(unsigned i, const void* name, size_t length, bool compressed)
{
    names[i].compressed = compressed;
    names[i].length = length;
    memcpy(names[i].name, name, MIN(length, sizeof(names[i].name)));
    kcbs[i].name = 0x40000 + i * sizeof(names[0]);
    kcbs[i].parent = i + 1 < G_N_ELEMENTS(kcbs) ? KCB(i + 1) : 0;
}

static char* guest_key_path(drakvuf_t drakvuf)
{
    static const uint64_t process[] = { 0x10008, 0x10010, 0, 0x20000 }, key_body[] = { 0, KCB(0) };
    drakvuf_trap_info_t info = { .proc_data.base_addr = 0x10000 };
    x86_registers_t regs = { 0 };
    info.regs = &regs;

    drakvuf->sizes[HANDLE_TABLE_ENTRY] = 8;
    drakvuf->offsets[CM_KEY_CONTROL_BLOCK] = 8;
    drakvuf->offsets[CM_KEY_PARENTKCB] = 8;
    drakvuf->offsets[CM_KEY_FLAGS] = 16;
    drakvuf->offsets[CM_KEY_NAMELENGTH] = 8;
    drakvuf->offsets[CM_KEY_NAMEBUFFER] = 10;
    guest.reads = guest.n_blocks = 0;
    guest_map(0x10000, process, sizeof(process));
    guest_map(0x20000, key_body, sizeof(key_body));
    guest_map(0x30000, kcbs, sizeof(kcbs));
    guest_map(0x40000, names, sizeof(names));
    return win_reg_keyhandle_path(drakvuf, &info, 4);
}

START_TEST(test_registry_path)
{
    drakvuf_t drakvuf = reader_start();

    guest_key(0, "Run", 3, true);
    guest_key(1, "Software", 8, true);
    guest_key(2, "MACHINE", 7, true);
    guest_key(3, "REGISTRY", 8, true);
    char* path = guest_key_path(drakvuf);
    ck_assert_str_eq(path, "\\REGISTRY\\MACHINE\\Software\\Run");
    g_free(path);

    // The longest name, one with characters that take two bytes in the guest, and one of code points below 256
    char* longest = g_strnfill(255, 'k');
    char* expected = g_strdup_printf("\\REGISTRY\\\u0416\uFFFD\u2400\u20AC\\\u00DCber\u2400\\%s", longest);
    static const uint16_t wide[] = { 0x416, 0xD800, 0, 0x20AC };
    guest_key(0, longest, 255, true);
    guest_key(1, "\xDC" "ber\0", 5, true);
    guest_key(2, wide, sizeof(wide), false);
    path = guest_key_path(drakvuf);
    ck_assert(path != NULL);
    ck_assert_str_eq(path, expected);
    g_free(path);
    g_free(longest);
    g_free(expected);

    uint16_t wide_longest[255];
    for (size_t i = 0; i < G_N_ELEMENTS(wide_longest); i++)
        wide_longest[i] = 0x20AC;
    guest_key(0, wide_longest, sizeof(wide_longest), false);
    path = guest_key_path(drakvuf);
    ck_assert(path != NULL);
    ck_assert_uint_eq(g_utf8_strlen(strrchr(path, '\\') + 1, -1), 255);
    g_free(path);

    // A name that cannot be read is said to be one, and the keys above it are still named
    guest_key(0, "Run", 3, true);
    guest_key(1, "Software", 8, true);
    guest_key(2, "MACHINE", 7, true);
    kcbs[1].name = 0x666000;
    path = guest_key_path(drakvuf);
    ck_assert_str_eq(path, "\\REGISTRY\\MACHINE\\" UNREADABLE_NAME "\\Run");
    g_free(path);

    // Not a key: nothing of it can be read
    for (size_t i = 0; i < G_N_ELEMENTS(kcbs); i++)
        kcbs[i].name = 0x666000;
    ck_assert(guest_key_path(drakvuf) == NULL);

    // A key that is its own parent
    guest_key(0, "Run", 3, true);
    guest_key(1, "Software", 8, true);
    kcbs[1].parent = KCB(1);
    guest.reads_max = 50000;
    path = guest_key_path(drakvuf);
    ck_assert(guest.reads < guest.reads_max);
    ck_assert_uint_le(strlen(path), 600 * strlen("\\Software"));
    g_free(path);
    reader_stop(drakvuf);
}
END_TEST

// A module at 0x700000: its headers, one page after another the dynamic section, .dynsym, .dynstr and the notes
#define MODULE 0x700000
static struct
{
    struct
    {
        uint32_t magic, pad[7];
        uint64_t phoff, shoff;
        uint32_t flags;
        uint16_t ehsize, phentsize, phnum, shdr[3];
        struct
        {
            uint32_t type, flags;
            uint64_t offset, vaddr, paddr, filesz, memsz, align;
        } ph[8];
    } header;
    uint64_t dynamic[8][2];
    struct
    {
        uint32_t name, info;
        uint64_t value, size;
    } dynsym[4];
    char dynstr[32];
    uint32_t notes[16];
} module;

static bool module_pid(drakvuf_t drakvuf, addr_t process, vmi_pid_t* pid)
{
    *pid = 1;
    return true;
}

static drakvuf_t module_start(void)
{
    static const char names[] = "\0fopen\0a_name_longer_than_any\0x";
    static const uint32_t notes[] = { 4, 4, 1, 0x554e47, 7, 4, 4, 3, 0x554e47, 0x04030201 };
    drakvuf_t drakvuf = reader_start();

    drakvuf->osi.get_process_pid = module_pid;
    drakvuf->offsets[ELF64HDR_PHOFF] = 32;
    drakvuf->offsets[ELF64HDR_PHENTSIZE] = 54;
    drakvuf->offsets[ELF64HDR_PHNUM] = 56;
    drakvuf->offsets[ELF64PHDR_VADDR] = 16;
    drakvuf->offsets[ELF64PHDR_MEMSZ] = 40;
    drakvuf->offsets[ELF64SYM_VALUE] = 8;

    memset(&module, 0, sizeof(module));
    module.header.magic = 0x464c457f;
    module.header.phoff = offsetof(typeof(module.header), ph);
    module.header.phentsize = sizeof(module.header.ph[0]);
    module.header.phnum = 2;
    module.header.ph[0].type = 4;
    module.header.ph[0].vaddr = 0x4000;
    module.header.ph[0].memsz = sizeof(notes);
    module.header.ph[1].type = 2;
    module.header.ph[1].vaddr = 0x1000;
    module.dynamic[0][0] = 5;
    module.dynamic[0][1] = MODULE + 0x3000;
    module.dynamic[1][0] = 6;
    module.dynamic[1][1] = MODULE + 0x2000;
    module.dynamic[2][0] = 0xb;
    module.dynamic[2][1] = sizeof(module.dynsym[0]);
    // "open" is the end of "fopen", and the last name ends with the memory
    module.dynsym[1].name = 8;
    module.dynsym[1].value = 0x10;
    module.dynsym[2].name = 2;
    module.dynsym[2].value = 0x20;
    module.dynsym[3].name = sizeof(names) - 2;
    module.dynsym[3].value = 0x30;
    memcpy(module.dynstr, names, sizeof(names));
    memcpy(module.notes, notes, sizeof(notes));
    guest_map(MODULE, &module.header, sizeof(module.header));
    guest_map(MODULE + 0x1000, module.dynamic, sizeof(module.dynamic));
    guest_map(MODULE + 0x2000, module.dynsym, sizeof(module.dynsym));
    guest_map(MODULE + 0x3000, module.dynstr, sizeof(names));
    guest_map(MODULE + 0x4000, module.notes, sizeof(notes));
    return drakvuf;
}

START_TEST(test_symbols_of_a_module)
{
    static const char* const wanted[] = { "open", "x", "fope", "missing" };
    static uint8_t letters[VMI_PS_4KB], symbol[VMI_PS_4KB];
    drakvuf_t drakvuf = module_start();
    addr_t vas[G_N_ELEMENTS(wanted)];

    linux_module_syms2va(drakvuf, 0x1000, MODULE, wanted, G_N_ELEMENTS(wanted), vas);
    ck_assert_uint_eq(vas[0], MODULE + 0x20);
    ck_assert_uint_eq(vas[1], MODULE + 0x30);
    ck_assert_uint_eq(vas[2], 0);
    ck_assert_uint_eq(vas[3], 0);

    // The process says of its module what it likes: entries of one byte over 1 GiB, all with a name that has no end
    memset(letters, 'a', sizeof(letters));
    memset(symbol, 1, sizeof(symbol));
    module.dynamic[0][1] = 0x100000000;
    module.dynamic[1][1] = 0x100000000 - (1 << 30);
    module.dynamic[2][1] = 1;
    guest_map_again(0x100000000, letters, sizeof(letters), 1ULL << 30);
    guest_map_again(0x100000000 - (1 << 30), symbol, sizeof(symbol), 1ULL << 30);
    guest.reads = guest.bytes = 0;
    guest.reads_max = 1000000;
    linux_module_syms2va(drakvuf, 0x1000, MODULE, wanted, G_N_ELEMENTS(wanted), vas);
    ck_assert(guest.reads < guest.reads_max);
    ck_assert_uint_le(guest.bytes, 16 << 20);
    reader_stop(drakvuf);
}
END_TEST

START_TEST(test_build_id_of_a_module)
{
    static const uint8_t zero[VMI_PS_4KB];
    drakvuf_t drakvuf = module_start();
    uint8_t id[20];

    ck_assert_uint_eq(linux_module_build_id(drakvuf, 0x1000, MODULE, id, sizeof(id)), 4);
    ck_assert(!memcmp(id, "\x01\x02\x03\x04", 4));

    // 1 GiB of empty notes, which the same header names 65535 times
    module.header.ph[0].vaddr = 0x100000000;
    module.header.ph[0].memsz = 1 << 30;
    guest_map_again(MODULE + 0x100000000, zero, sizeof(zero), 1ULL << 30);
    guest.reads = 0;
    ck_assert_uint_eq(linux_module_build_id(drakvuf, 0x1000, MODULE, id, sizeof(id)), 0);
    ck_assert_uint_le(guest.reads, 10000);
    module.header.phentsize = 0;
    module.header.phnum = 65535;
    ck_assert_uint_eq(linux_module_build_id(drakvuf, 0x1000, MODULE, id, sizeof(id)), 0);
    ck_assert_uint_eq(linux_module_span(drakvuf, 0x1000, MODULE), 0);
    ck_assert_uint_le(guest.reads, 10000);
    reader_stop(drakvuf);
}
END_TEST

// A process with more mappings than a walk of their list goes through: the kernel's tree of them has them all
START_TEST(test_mapping_of_an_address)
{
    // vm_start, vm_end, vm_next, vm_file, then the node: colour, right, left
    enum { VMA = 0x100000, NODE = 32, MANY = 70000, FAR = MANY - 3 };
    static uint64_t (*vmas)[7];
    static uint64_t task[] = { 0x2000 }, mm[] = { VMA, 0 };         // mmap, mm_rb
    drakvuf_t drakvuf = reader_start();
    addr_t start = 0, end = 0, file = 0;

    vmas = g_malloc0_n(MANY, sizeof(vmas[0]));
#define VMA_AT(i) (VMA + (i) * sizeof(vmas[0]))
#define NODE_AT(i) (VMA_AT(i) + NODE)
    for (int i = 0; i < MANY; i++)
    {
        vmas[i][0] = (i + 1) * 0x10000ULL;
        vmas[i][1] = vmas[i][0] + 0x1000;
        vmas[i][2] = i + 1 < MANY ? VMA_AT(i + 1) : 0;
        vmas[i][3] = i == FAR ? 0x7777 : 0;
    }
    // Of the tree only the way to the one looked for, with a step to each side
    mm[1] = NODE_AT(1000);
    vmas[1000][5] = NODE_AT(MANY - 1);
    vmas[MANY - 1][6] = NODE_AT(FAR);

    drakvuf->osi.get_process_pid = module_pid;
    drakvuf->offsets[VM_AREA_STRUCT_END] = 8;
    drakvuf->offsets[VM_AREA_STRUCT_NEXT] = 16;
    drakvuf->offsets[VM_AREA_STRUCT_FILE] = 24;
    guest_map(0x1000, task, sizeof(task));
    guest_map(0x2000, mm, sizeof(mm));
    guest_map(VMA, vmas, MANY * sizeof(vmas[0]));

    // A profile without the tree: the list, up to its bound
    ck_assert(linux_find_vma(drakvuf, 0x1000, vmas[5][0] + 1, &start, &end) && start == vmas[5][0]);
    ck_assert(!linux_find_vma(drakvuf, 0x1000, vmas[FAR][0] + 1, &start, &end));

    drakvuf->offsets[MM_STRUCT_MM_RB] = 8;
    drakvuf->offsets[VM_AREA_STRUCT_RB] = NODE;
    drakvuf->offsets[RB_NODE_RIGHT] = 8;
    drakvuf->offsets[RB_NODE_LEFT] = 16;
    guest.reads = 0;
    ck_assert(linux_find_vma(drakvuf, 0x1000, vmas[FAR][0] + 1, &start, &end));
    ck_assert(start == vmas[FAR][0] && end == vmas[FAR][1]);
    ck_assert_uint_le(guest.reads, 20);
    ck_assert(linux_find_vma_file(drakvuf, 0x1000, vmas[FAR][0], &file) && file == 0x7777);
    // One the tree does not have, as while another vCPU changes it, and one between two mappings
    ck_assert(linux_find_vma(drakvuf, 0x1000, vmas[5][0], &start, &end) && start == vmas[5][0]);
    ck_assert(!linux_find_vma(drakvuf, 0x1000, vmas[5][1], &start, &end));

    // A tree and a list that lead round
    vmas[1000][5] = NODE_AT(1000);
    vmas[0][2] = VMA_AT(0);
    guest.reads = 0;
    ck_assert(!linux_find_vma(drakvuf, 0x1000, vmas[FAR][0], &start, &end));
    ck_assert_uint_le(guest.reads, 4 * 65536);
    reader_stop(drakvuf);
    g_free(vmas);
}
END_TEST

START_TEST(test_environment_of_a_process)
{
    // An empty string, one that is no variable, and no NUL at the end
    static const char strings[] = "PATH=/bin:/usr/bin\0\0title\0EMPTY=\0A=b=c";
    static const uint8_t page[VMI_PS_4KB];
    static uint64_t task[] = { 0x2000 }, mm[2];
    drakvuf_t drakvuf = reader_start();
    x86_registers_t regs = { 0 };
    drakvuf_trap_info_t info = { .regs = &regs, .proc_data.base_addr = 0x1000 };
    GHashTable* env = NULL;

    drakvuf->offsets[MM_STRUCT_ENV_END] = 8;
    guest_map(0x1000, task, sizeof(task));
    guest_map(0x2000, mm, sizeof(mm));
    guest_map(0x10000, strings, sizeof(strings) - 1);
    guest_map_again(0x100000, page, sizeof(page), 64 << 20);

    // One page, mapped again and again
    mm[0] = 0x100000;
    mm[1] = mm[0] + (64 << 20);
    ck_assert(!linux_get_current_process_environ(drakvuf, &info, &env));
    ck_assert_uint_le(guest.bytes, 1 << 20);

    mm[0] = 0x10000;
    mm[1] = mm[0] + sizeof(strings) - 1;
    ck_assert(linux_get_current_process_environ(drakvuf, &info, &env));
    ck_assert_uint_eq(g_hash_table_size(env), 3);
    ck_assert_str_eq(g_hash_table_lookup(env, "PATH"), "/bin:/usr/bin");
    ck_assert_str_eq(g_hash_table_lookup(env, "EMPTY"), "");
    ck_assert_str_eq(g_hash_table_lookup(env, "A"), "b=c");
    g_hash_table_destroy(env);
    reader_stop(drakvuf);
}
END_TEST

// What Windows takes for a string is any row of 16-bit units
START_TEST(test_strings_of_windows)
{
    static const struct
    {
        uint16_t units[8];
        const char* utf8;
    } strings[] =
    {
        { { 'a', 0x20AC, 0xD83D, 0xDE00, 'b' }, "a\u20AC\U0001F600b" },
        { { 'a', 0xD800, 'b' }, "a\uFFFDb" },
        { { 'a', 0xDC00, 0xD800, 'b' }, "a\uFFFD\uFFFDb" },
        { { 0xD83D, 0xD83D, 0xDE00, 0xD83D }, "\uFFFD\U0001F600\uFFFD" },
        { { 0xFFFE, 'a', 'b' }, "\xEF\xBF\xBE" "ab" },
        { { 0xFEFF, 'a', 'b' }, "\uFEFF" "ab" },
    };
    drakvuf_t drakvuf = reader_start();

    for (size_t i = 0; i < G_N_ELEMENTS(strings); i++)
    {
        ACCESS_CONTEXT(ctx, .addr = 0x1000 * (i + 1));
        size_t length = 0;
        guest_map(ctx.addr, strings[i].units, sizeof(strings[i].units));
        while (strings[i].units[length])
            length++;
        unicode_string_t* us = drakvuf_read_wchar_array(drakvuf, &ctx, length);
        ck_assert(us != NULL);
        ck_assert_str_eq((char*)us->contents, strings[i].utf8);
        ck_assert_uint_eq(us->length, strlen(strings[i].utf8));
        vmi_free_unicode_str(us);
    }

    // Nothing but halves, as many as are read: every one is three bytes long now
    static uint16_t halves[VMI_READ_STR_MAX / 2];
    for (size_t i = 0; i < G_N_ELEMENTS(halves); i++)
        halves[i] = 0xDC00;
    guest_map(0x1000000, halves, sizeof(halves));
    ACCESS_CONTEXT(ctx, .addr = 0x1000000);
    unicode_string_t* us = drakvuf_read_wchar_array(drakvuf, &ctx, 1000);
    ck_assert(us != NULL);
    ck_assert_uint_eq(us->length, 3000);
    vmi_free_unicode_str(us);
    us = drakvuf_read_wchar_array(drakvuf, &ctx, G_N_ELEMENTS(halves));
    ck_assert(us != NULL);
    ck_assert(us->length > 3 * G_N_ELEMENTS(halves));
    ck_assert(g_utf8_validate((char*)us->contents, us->length, NULL));
    vmi_free_unicode_str(us);
    reader_stop(drakvuf);
}
END_TEST

// The kernel takes a counted string by its length, whatever is in it: a value called "\0Run" is not the default one
START_TEST(test_counted_string_with_a_nul)
{
    static const struct
    {
        uint16_t units[8];
        size_t length;
        const char* counted;    // read as a UNICODE_STRING
        const char* array;      // and as characters whose number is known, where the NUL at the end may be one
    } strings[] =
    {
        { { 0, 'R', 'u', 'n' }, 4, "\u2400Run", "\u2400Run" },
        { { 'a', 0, 0, 0x20AC }, 4, "a\u2400\u2400\u20AC", "a\u2400\u2400\u20AC" },
        { { 'R', 'u', 'n', 0 }, 4, "Run\u2400", "Run" },
        { { 'R', 'u', 'n', 0 }, 3, "Run", "Run" },
        { { 0 }, 1, "\u2400", "" },
        { { 'x' }, 0, "", "" },
    };
    drakvuf_t drakvuf = reader_start();

    for (size_t i = 0; i < G_N_ELEMENTS(strings); i++)
    {
        ACCESS_CONTEXT(ctx, .addr = 0x1000 * (i + 1));
        guest_map(ctx.addr, strings[i].units, sizeof(strings[i].units));
        guest.unicode_length = strings[i].length * 2;
        unicode_string_t* us = drakvuf_read_unicode_common(drakvuf, &ctx);
        ck_assert(us != NULL);
        ck_assert_str_eq((char*)us->contents, strings[i].counted);
        ck_assert_uint_eq(us->length, strlen(strings[i].counted));
        vmi_free_unicode_str(us);

        us = drakvuf_read_wchar_array(drakvuf, &ctx, strings[i].length);
        ck_assert(us != NULL);
        ck_assert_str_eq((char*)us->contents, strings[i].array);
        vmi_free_unicode_str(us);
    }
    reader_stop(drakvuf);
}
END_TEST

static char* guest_ascii(drakvuf_t drakvuf, addr_t addr)
{
    x86_registers_t regs = { 0 };
    drakvuf_trap_info_t info = { .regs = &regs };
    return drakvuf_read_ascii_str(drakvuf, &info, addr);
}

// A string whose end is on a page that is not there says so, and only that one
START_TEST(test_string_that_goes_on_where_nothing_is_mapped)
{
    static const char page[VMI_PS_4KB] = "", next[] = "/passwd";
    static char first[VMI_PS_4KB];
    drakvuf_t drakvuf = reader_start();

    memset(first, 'x', sizeof(first));
    memcpy(first + sizeof(first) - 4, "/etc", 4);
    guest_map(0x1000, first, sizeof(first));
    char* str = guest_ascii(drakvuf, 0x1ffc);
    ck_assert_str_eq(str, "/etc [rest unreadable by DRAKVUF]");
    g_free(str);

    guest_map(0x2000, next, sizeof(next));
    str = guest_ascii(drakvuf, 0x1ffc);
    ck_assert_str_eq(str, "/etc/passwd");
    g_free(str);

    // The NUL is the first byte of the next page, or nothing is there at all
    guest_map(0x4000, first, sizeof(first));
    guest_map(0x5000, page, sizeof(page));
    str = guest_ascii(drakvuf, 0x4ffc);
    ck_assert_str_eq(str, "/etc");
    g_free(str);
    str = guest_ascii(drakvuf, 0x5000);
    ck_assert_str_eq(str, "");
    g_free(str);
    ck_assert(guest_ascii(drakvuf, 0x9000) == NULL);
    reader_stop(drakvuf);
}
END_TEST

// The length counts the NUL. Read in few pieces, of which none goes beyond the page the string ends on
START_TEST(test_length_of_a_wide_string)
{
    static uint8_t pages[2 * VMI_PS_4KB];
    drakvuf_t drakvuf = reader_start();
    ACCESS_CONTEXT(ctx, .addr = 0x1000);

    memset(pages, 'a', sizeof(pages));
    guest_map(0x1000, pages, sizeof(pages));
    ck_assert_uint_eq(drakvuf_wchar_string_length(drakvuf, &ctx), 0); // no end before memory that is not mapped

    pages[sizeof(pages) - 2] = pages[sizeof(pages) - 1] = 0;
    guest.reads = 0;
    ck_assert_uint_eq(drakvuf_wchar_string_length(drakvuf, &ctx), VMI_PS_4KB);
    ck_assert_uint_le(guest.reads, 2 * VMI_PS_4KB / 100);
    ctx.addr = 0x1000 + sizeof(pages) - 2;
    ck_assert_uint_eq(drakvuf_wchar_string_length(drakvuf, &ctx), 1);

    // At an odd address, the NUL and a character before it on two pages
    ctx.addr = 0x1001;
    pages[VMI_PS_4KB - 1] = pages[VMI_PS_4KB] = 0;
    ck_assert_uint_eq(drakvuf_wchar_string_length(drakvuf, &ctx), VMI_PS_4KB / 2);
    pages[VMI_PS_4KB] = 'a';
    pages[VMI_PS_4KB + 1] = pages[VMI_PS_4KB + 2] = 0;
    ck_assert_uint_eq(drakvuf_wchar_string_length(drakvuf, &ctx), VMI_PS_4KB / 2 + 1);
    reader_stop(drakvuf);
}
END_TEST

int main(void)
{
    Suite* s = suite_create("libdrakvuf");
    TCase* tc_core = tcase_create("Core");
    tcase_set_timeout(tc_core, 60);
    tcase_add_test(tc_core, test_shadow_pages_are_bounded);
    tcase_add_test(tc_core, test_breakpoints_on_more_pages_are_refused);
    tcase_add_test(tc_core, test_no_page_for_a_frame_that_has_no_memory);
    tcase_add_test(tc_core, test_views_the_guest_emptied_end_the_trace);
    tcase_add_test(tc_core, test_int3_of_the_guest_does_not_end_the_trace);
    tcase_add_test(tc_core, test_lists_of_windows_end);
    tcase_add_test(tc_core, test_memory_map_of_a_process_ends);
    tcase_add_test(tc_core, test_directory_with_an_object_that_cannot_be_read);
    tcase_add_test(tc_core, test_wow64_thread_of_a_process_in_no_list);
    tcase_add_test(tc_core, test_handles_the_kernel_refuses);
    tcase_add_test(tc_core, test_process_of_a_handle);
    tcase_add_test(tc_core, test_list_of_linux_ends);
    tcase_add_test(tc_core, test_path_of_a_file_is_bounded);
    tcase_add_test(tc_core, test_path_without_its_beginning_says_so);
    tcase_add_test(tc_core, test_path_of_a_memfd);
    tcase_add_test(tc_core, test_registry_path);
    tcase_add_test(tc_core, test_symbols_of_a_module);
    tcase_add_test(tc_core, test_build_id_of_a_module);
    tcase_add_test(tc_core, test_mapping_of_an_address);
    tcase_add_test(tc_core, test_environment_of_a_process);
    tcase_add_test(tc_core, test_strings_of_windows);
    tcase_add_test(tc_core, test_length_of_a_wide_string);
    tcase_add_test(tc_core, test_string_that_goes_on_where_nothing_is_mapped);
    tcase_add_test(tc_core, test_counted_string_with_a_nul);
    suite_add_tcase(s, tc_core);

    SRunner* sr = srunner_create(s);
    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);

    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
