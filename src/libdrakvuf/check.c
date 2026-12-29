#include "check_guest.h"
#include "win.h"
#include "win-offsets.h"
#include "linux.h"
#include "linux-offsets.h"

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

    // A key that is its own parent
    kcbs[1].parent = KCB(1);
    guest.reads_max = 50000;
    path = guest_key_path(drakvuf);
    ck_assert(guest.reads < guest.reads_max);
    ck_assert_uint_le(strlen(path), 600 * strlen("\\Software"));
    g_free(path);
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
    tcase_add_test(tc_core, test_int3_of_the_guest_does_not_end_the_trace);
    tcase_add_test(tc_core, test_lists_of_windows_end);
    tcase_add_test(tc_core, test_list_of_linux_ends);
    tcase_add_test(tc_core, test_registry_path);
    suite_add_tcase(s, tc_core);

    SRunner* sr = srunner_create(s);
    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);

    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
