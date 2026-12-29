#include "plugins/plugins_ex.h"
#include "private.h"

#include <cstdlib>
#include <vector>

#include <check.h>

using namespace fileextractor_ns;

START_TEST(test_buffer_has_one_user)
{
    buffer_pools pools;
    ck_assert_uint_eq(pools.take(), 0);

    // Two files at once: each allocates its own, and a third finds none free
    addr_t first = 0x1000, second = 0x2000;
    pools.add_taken(first);
    ck_assert_uint_eq(pools.take(), 0);
    pools.add_taken(second);
    ck_assert_uint_eq(pools.take(), 0);

    pools.give_back(second);
    ck_assert_uint_eq(second, 0);
    ck_assert_uint_eq(pools.take(), 0x2000);

    // A task without one, or that has given it back already
    pools.give_back(second);
    ck_assert_uint_eq(pools.take(), 0);
}
END_TEST

START_TEST(test_waiting_writes_have_a_limit)
{
    const uint64_t MiB = 1ULL << 20;
    const std::vector<uint8_t> page(4096);
    uint64_t total = 0;
    task_t one{ 4, "a", task_t::task_reason::write, 0 }, other{ 8, "b", task_t::task_reason::write, 0 };

    // An ordinary write, and one that is larger than a file may keep waiting
    ck_assert(one.room_to_defer(MiB, total));
    ck_assert(one.room_to_defer(60 * MiB, total));
    ck_assert(!one.room_to_defer(0xffffffff, total));

    // What the writes to other files hold counts too
    ck_assert(other.room_to_defer(60 * MiB, task_t::DEFERRED_MAX_TOTAL_BYTES - 64 * MiB));
    ck_assert(!other.room_to_defer(60 * MiB, task_t::DEFERRED_MAX_TOTAL_BYTES - 32 * MiB));

    // As long as they wait
    for (int i = 0; i < 256; i++)
        one.defer(i * 4096, page.data(), page.size(), total);
    other.defer(0, page.data(), page.size(), total);
    ck_assert_uint_eq(total, one.deferred_bytes + other.deferred_bytes);
    ck_assert_uint_gt(total, MiB);
    one.forget_deferred(total);
    ck_assert_uint_eq(total, other.deferred_bytes);
    one.forget_deferred(total);
    other.forget_deferred(total);
    ck_assert_uint_eq(total, 0);
}
END_TEST

START_TEST(test_small_waiting_writes_count_whole)
{
    // A byte each: what holds it is many times as large
    const uint8_t byte = 0;
    uint64_t total = 0;
    task_t task{ 4, "a", task_t::task_reason::write, 0 };
    size_t writes = 0;
    while (writes < 2000000 && task.room_to_defer(1, total))
    {
        task.defer(writes, &byte, 1, total);
        writes++;
    }
    ck_assert_uint_lt(writes, 1000000);
    ck_assert_uint_gt(writes, 500000);
}
END_TEST

START_TEST(test_followed_files_have_a_limit)
{
    // Far more than a guest has open, with names of an ordinary length
    followed_files followed;
    for (int i = 0; i < 10000; i++)
    {
        ck_assert(!followed.full(200));
        followed.add(200);
    }

    // As many as there can be, and what goes to make room
    while (!followed.full(200))
        followed.add(200);
    ck_assert_uint_eq(followed.count, MAX_FOLLOWED_FILES);
    size_t gone = 0;
    for (; followed.crowded(); gone++)
        followed.remove(200);
    ck_assert_uint_eq(gone, MAX_FOLLOWED_FILES / 4);
    ck_assert(!followed.full(200));

    // Fewer with the longest names
    followed = {};
    while (!followed.full(98304))
        followed.add(98304);
    ck_assert_uint_lt(followed.count, 1000);
    while (followed.crowded())
        followed.remove(98304);
    ck_assert(!followed.full(98304));
}
END_TEST

static Suite* fileextractor_suite(void)
{
    Suite* s = suite_create("fileextractor");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_buffer_has_one_user);
    tcase_add_test(tc_core, test_waiting_writes_have_a_limit);
    tcase_add_test(tc_core, test_small_waiting_writes_count_whole);
    tcase_add_test(tc_core, test_followed_files_have_a_limit);
    suite_add_tcase(s, tc_core);
    return s;
}

int main(void)
{
    SRunner* sr = srunner_create(fileextractor_suite());

    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return number_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
