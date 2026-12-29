#include "module_list.h"

#include <cstdlib>
#include <map>

#include <check.h>

static constexpr addr_t HEAD = 0x1000, RVA = 0x30;

// A process's memory, made up: address -> the pointer there
struct fake_list
{
    std::map<addr_t, addr_t> memory;
    size_t reads = 0;

    void module(addr_t at, addr_t next, addr_t base)
    {
        memory[at] = next;
        memory[at + RVA] = base;
    }

    sptr_type_t find(addr_t base)
    {
        reads = 0;
        return find_linked_module(HEAD, RVA, base, [&](addr_t at, addr_t* to)
        {
            reads++;
            auto found = memory.find(at);
            if (found == memory.end())
                return false;
            *to = found->second;
            return true;
        });
    }
};

START_TEST(test_module_list_ordinary)
{
    fake_list list;
    list.module(HEAD, 0x2000, 0x400000);        // the executable
    list.module(0x2000, 0x3000, 0x7ff0000);
    list.module(0x3000, 0x4000, 0x7fe0000);
    list.module(0x4000, HEAD, 0);               // the end of the list, no module

    ck_assert(list.find(0x400000) == MAIN);
    ck_assert(list.find(0x7ff0000) == LINKED);
    ck_assert(list.find(0x7fe0000) == LINKED);
    ck_assert(list.find(0x5550000) == UNLINKED);

    // A base that cannot be read is another module's, a link that cannot be read is an error
    list.memory.erase(0x2000 + RVA);
    ck_assert(list.find(0x7fe0000) == LINKED);
    list.memory[0x2000] = 0xdead;
    ck_assert(list.find(0x7fe0000) == ERROR);
    list.memory[0x2000] = 0;
    ck_assert(list.find(0x7fe0000) == UNLINKED);
}
END_TEST

// second->Flink = second: one pointer in the process's own memory
START_TEST(test_module_list_without_end)
{
    fake_list list;
    list.module(HEAD, 0x2000, 0x400000);
    list.module(0x2000, 0x2000, 0x7ff0000);

    ck_assert(list.find(0x5550000) == UNLINKED);
    ck_assert_uint_le(list.reads, 2 * (MAX_LINKED_MODULES + 1));
    ck_assert(list.find(0x7ff0000) == LINKED);
}
END_TEST

static Suite* memdump_suite(void)
{
    Suite* s = suite_create("memdump");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_module_list_ordinary);
    tcase_add_test(tc_core, test_module_list_without_end);
    suite_add_tcase(s, tc_core);
    return s;
}

int main(void)
{
    SRunner* sr = srunner_create(memdump_suite());

    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return number_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
