#include "tcp_owner.h"

#include <cstdlib>
#include <set>

#include <check.h>

static constexpr uint64_t SYSTEM = 0xffff888000100000, BROWSER = 0xffff888000200000, SAMPLE = 0xffff888000300000, OTHER = 0xffff888000400000;
static constexpr size_t OWNER = (0x2d8 - tcp_owner::FIRST) / 8, ELSEWHERE = 5;
static std::set<uint64_t> processes;

static bool is_process(uint64_t address)
{
    return processes.count(address);
}

static tcp_owner::block block_of(uint64_t owner, uint64_t elsewhere = 0)
{
    tcp_owner::block values{};
    // What else is there: a list, a counter, a pointer to no process
    values[0] = 0xffff888000900000, values[1] = 77, values[OWNER + 1] = 0xffff888000900010;
    values[OWNER] = owner, values[ELSEWHERE] = elsewhere;
    return values;
}

START_TEST(test_owner_is_found)
{
    processes = { SYSTEM, BROWSER, SAMPLE, OTHER };
    tcp_owner owner;
    // The first ones, by the process that runs. One that is put off is nobody's yet
    ck_assert(owner.find(block_of(SAMPLE), SYSTEM, is_process) == 0);
    ck_assert(owner.find(block_of(BROWSER), BROWSER, is_process) == BROWSER);
    ck_assert(owner.find(block_of(BROWSER), BROWSER, is_process) == BROWSER);
    ck_assert(owner.offset() == 0);
    ck_assert(owner.find(block_of(SAMPLE), OTHER, is_process) == 0);
    ck_assert(owner.find(block_of(SAMPLE), SAMPLE, is_process) == SAMPLE);
    // Known now
    ck_assert(owner.offset() == 0x2d8);
    ck_assert(owner.find(block_of(SAMPLE), SYSTEM, is_process) == SAMPLE);
    ck_assert(owner.find(block_of(BROWSER), SAMPLE, is_process) == BROWSER);
    ck_assert(owner.find(block_of(OTHER), 0, is_process) == OTHER);
    // It has ended, and its memory is something else
    processes.erase(SAMPLE);
    ck_assert(owner.find(block_of(SAMPLE), SYSTEM, is_process) == 0);
    ck_assert(owner.find(block_of(0), SYSTEM, is_process) == 0);
    ck_assert(!owner.given_up());
}
END_TEST

START_TEST(test_two_places_name_nobody)
{
    processes = { SYSTEM, BROWSER, SAMPLE, OTHER };
    // Before one is known, another process in the block is a doubt
    tcp_owner owner;
    ck_assert(owner.find(block_of(BROWSER, SAMPLE), BROWSER, is_process) == 0);
    // Both were right for two processes: whichever says something else later, nobody
    for (int i = 0; i < 4; i++)
        ck_assert(owner.find(block_of(i % 2 ? SAMPLE : BROWSER, i % 2 ? SAMPLE : BROWSER), i % 2 ? SAMPLE : BROWSER, is_process));
    ck_assert(owner.find(block_of(SAMPLE, OTHER), SYSTEM, is_process) == 0);
    ck_assert(owner.find(block_of(SAMPLE, SAMPLE), SYSTEM, is_process) == SAMPLE);
    // What an earlier connection left there is right now and then
    tcp_owner other;
    for (int i = 0; i < 20; i++)
        ck_assert(other.find(block_of(i % 2 ? SAMPLE : BROWSER, i < 2 ? (i ? SAMPLE : BROWSER) : 0), i % 2 ? SAMPLE : BROWSER, is_process));
    ck_assert(other.find(block_of(SAMPLE, OTHER), SYSTEM, is_process) == SAMPLE);
}
END_TEST

START_TEST(test_it_is_somewhere_else)
{
    processes = { SYSTEM, BROWSER, SAMPLE };
    tcp_owner owner;
    unsigned said = 0;
    for (unsigned i = 0; i < 4 * tcp_owner::MAX_UNKNOWN; i++)
    {
        ck_assert(owner.find(block_of(0), i % 2 ? SAMPLE : BROWSER, is_process) == 0);
        said += owner.given_up();
    }
    ck_assert_uint_eq(said, 1);
    // One process alone does not say where it is: it can be anything's place
    tcp_owner one;
    for (int i = 0; i < 100; i++)
        ck_assert(one.find(block_of(BROWSER), BROWSER, is_process) == BROWSER);
    ck_assert(one.find(block_of(SAMPLE), BROWSER, is_process) == 0);
    ck_assert(!one.given_up());
}
END_TEST

int main(void)
{
    Suite* s = suite_create("socketmon");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_owner_is_found);
    tcase_add_test(tc_core, test_two_places_name_nobody);
    tcase_add_test(tc_core, test_it_is_somewhere_else);
    suite_add_tcase(s, tc_core);
    SRunner* sr = srunner_create(s);
    srunner_run_all(sr, CK_VERBOSE);
    const int failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
