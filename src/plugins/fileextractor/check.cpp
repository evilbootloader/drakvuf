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

static Suite* fileextractor_suite(void)
{
    Suite* s = suite_create("fileextractor");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_buffer_has_one_user);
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
