#include <memory>
#include <vector>

#include "plugins/output_format.h"
#include "plugins/helpers/return_hooks.h"

// Last: its macro `fail` is a member's name in the C++ streams
#include <check.h>

START_TEST(test_return_hooks)
{
    return_hooks<int> hooks;
    const auto id = [](uint64_t thread, uint64_t from)
    {
        return std::make_pair(thread, from);
    };

    // Calls that return
    for (int i = 0; i < 100000; i++)
    {
        ck_assert(!hooks.add(id(i % 7, 0x1000), std::make_unique<int>(i)));
        hooks.erase(id(i % 7, 0x1000));
    }
    ck_assert(hooks.size() == 0);

    // The same thread from the same place again: the one before was left
    ck_assert(!hooks.add(id(1, 0x1000), std::make_unique<int>(1)));
    ck_assert(!hooks.add(id(1, 0x1000), std::make_unique<int>(2)));
    ck_assert(hooks.size() == 1);
    hooks.erase(id(2, 0x1000));
    ck_assert(hooks.size() == 1);
    hooks.erase(id(1, 0x1000));

    // Calls that never do, each from another place
    size_t dropped = 0;
    for (int i = 0; i < 100000; i++)
    {
        dropped += hooks.add(id(1, 0x1000 + i), std::make_unique<int>(i));
        ck_assert(hooks.size() <= return_hooks<int>::max_pending);
    }
    ck_assert(dropped + hooks.size() == 100000);

    // The oldest went, the newest is there
    const size_t left = hooks.size();
    hooks.erase(id(1, 0x1000));
    ck_assert(hooks.size() == left);
    hooks.erase(id(1, 0x1000 + 99999));
    ck_assert(hooks.size() == left - 1);
}
END_TEST

static Suite* unixsocketmon_suite(void)
{
    Suite* s = suite_create("unixsocketmon");
    TCase* tc_core = tcase_create("Core");

    tcase_add_test(tc_core, test_return_hooks);
    suite_add_tcase(s, tc_core);
    return s;
}

int main(void)
{
    int number_failed;
    SRunner* sr = srunner_create(unixsocketmon_suite());

    srunner_run_all(sr, CK_ENV);
    number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
