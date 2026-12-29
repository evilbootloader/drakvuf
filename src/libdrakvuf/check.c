#include "check_guest.h"

#include <check.h>

static event_response_t trap_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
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

int main(void)
{
    Suite* s = suite_create("libdrakvuf");
    TCase* tc_core = tcase_create("Core");
    tcase_set_timeout(tc_core, 60);
    tcase_add_test(tc_core, test_shadow_pages_are_bounded);
    tcase_add_test(tc_core, test_breakpoints_on_more_pages_are_refused);
    tcase_add_test(tc_core, test_no_page_for_a_frame_that_has_no_memory);
    suite_add_tcase(s, tc_core);

    SRunner* sr = srunner_create(s);
    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);

    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
