#include "dump_budget.h"
#include "module_list.h"
#include "protected_pages.h"

#include <algorithm>
#include <cstdlib>
#include <map>
#include <vector>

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

// 64 MiB, the largest region that is dumped
static constexpr size_t REGION = (64ULL << 20) / VMI_PS_4KB;

static std::vector<void*> region(size_t count, void* page)
{
    return std::vector<void*>(count, page);
}

static size_t dump(dump_budget& budget, const std::vector<void*>& pages)
{
    size_t count = budget.room_for(pages.data(), pages.size());
    budget.take(pages.data(), count);
    return count;
}

START_TEST(test_absent_memory_takes_no_room)
{
    static char memory;
    dump_budget budget;
    auto payload = region(100, &memory);

    // As many regions of 64 MiB with one page in memory as would have been the whole trace's
    auto holes = region(REGION, nullptr);
    ck_assert_uint_eq(dump_budget::present(holes.data(), holes.size()), 0);
    holes[1] = &memory;
    for (int i = 0; i < 32; i++)
        ck_assert_uint_eq(dump(budget, holes), REGION);
    ck_assert_uint_eq(dump(budget, payload), 100);

    // There is an end to them too. Then what is before the first hole is dumped.
    for (int i = 0; i < 32; i++)
        dump(budget, holes);
    ck_assert_uint_eq(dump(budget, holes), 0);
    std::fill(payload.begin() + 40, payload.end(), nullptr);
    ck_assert_uint_eq(dump(budget, payload), 40);
}
END_TEST

START_TEST(test_memory_takes_room)
{
    static char memory;
    dump_budget budget;
    auto full = region(REGION, &memory);

    for (int i = 0; i < 31; i++)
        ck_assert_uint_eq(dump(budget, full), REGION);
    ck_assert_uint_eq(dump(budget, region(1, &memory)), 1);
    // No room for all of it, so for none, and for what is smaller still
    ck_assert_uint_eq(dump(budget, full), 0);
    ck_assert_uint_eq(dump(budget, region(50, &memory)), 50);
}
END_TEST

// Pages that cannot be mapped are left out, and found without a call for each page
START_TEST(test_page_that_cannot_be_mapped)
{
    static char memory;
    std::vector<size_t> bad;
    size_t calls = 0;
    const auto map = [&](size_t first, size_t count, void** pages)
    {
        calls++;
        for (size_t i = 0; i < count; i++)
            pages[i] = reinterpret_cast<void*>(i);
        for (size_t page : bad)
            if (page >= first && page < first + count)
                return false;
        std::fill(pages, pages + count, &memory);
        return true;
    };
    const auto absent = [&]
    {
        auto pages = region(REGION, nullptr);
        unsigned failures = 0;
        calls = 0;
        map_region(map, 0, pages.size(), pages.data(), failures);
        for (size_t i = 0; i < pages.size(); i++)
            ck_assert(pages[i] == &memory || pages[i] == nullptr);
        for (size_t page : bad)
            ck_assert(pages[page] == nullptr);
        return static_cast<size_t>(std::count(pages.begin(), pages.end(), nullptr));
    };

    ck_assert_uint_eq(absent(), 0);
    ck_assert_uint_eq(calls, 1);
    bad = { 0 };
    ck_assert_uint_eq(absent(), 1);
    ck_assert_uint_le(calls, 2 * 14 + 1);
    bad = { 0, 7, 5000, REGION - 1 };
    ck_assert_uint_eq(absent(), 4);

    // All of a device's memory: a few are tried
    bad.clear();
    for (size_t i = 0; i < REGION; i++)
        bad.push_back(i);
    ck_assert_uint_eq(absent(), REGION);
    ck_assert_uint_le(calls, 100);
}
END_TEST

START_TEST(test_large_region_is_cut_a_few_times)
{
    dump_budget budget;
    for (unsigned i = 0; i < DUMP_MAX_CUT; i++)
    {
        ck_assert(budget.may_cut(100));
        budget.count_cut(100);
    }
    ck_assert(!budget.may_cut(100));
    ck_assert(budget.may_cut(101));
}
END_TEST

// One page each, with another byte in it
START_TEST(test_files_have_a_limit)
{
    static char memory;
    dump_budget budget;
    const auto page = region(1, &memory);
    size_t files = 0;
    while (files < 1000000 && dump(budget, page))
        files++;
    ck_assert_uint_eq(files, DUMP_MAX_FILES);
}
END_TEST

// The entry of a page as Linux 5.15 on x86-64 leaves it: the flags of PAGE_NONE, or those of a swapped-out page
static uint64_t protnone(uint64_t pa, uint64_t flags = 0x8000000000000160)
{
    return (~pa & 0x000ffffffffff000) | flags;
}

START_TEST(test_protected_page_is_in_memory)
{
    page_info_t info = {};
    info.x86_ia32e.pgd_value = 0x1234067;
    info.x86_ia32e.pte_value = protnone(0x12345000);
    ck_assert_uint_eq(linux_protected_frame(info), 0x12345000);
    // Never touched, swapped out, or there for anybody to read
    const std::vector<uint64_t> others = { 0, 0x7c00000000000200, 0x12345067, 0x12345167 };
    for (uint64_t entry : others)
    {
        info.x86_ia32e.pte_value = entry;
        ck_assert_uint_eq(linux_protected_frame(info), 0);
    }

    // One of 2 MiB, and what is left of a walk that ended before it
    info.vaddr = 0x7f0000345678;
    info.x86_ia32e.pte_value = 0;
    info.x86_ia32e.pgd_value = protnone(0x40000000, 0x80000000000001e0);
    ck_assert_uint_eq(linux_protected_frame(info), 0x40145000);
    info.x86_ia32e.pgd_value = 0;
    ck_assert_uint_eq(linux_protected_frame(info), 0);
}
END_TEST

START_TEST(test_protected_pages_are_dumped)
{
    static char memory, own[8];
    static constexpr addr_t VA = 0x7f00001ff000;    // the last page of one table, the rest in the next ones
    std::vector<void*> pages(2000, nullptr);
    pages[1] = &memory;
    size_t looks = 0;
    std::vector<unsigned long> asked;
    const auto lookup = [&](addr_t va, page_info_t* info)
    {
        looks++;
        const size_t page = (va - VA) / VMI_PS_4KB;
        if (page <= 512)
            info->x86_ia32e.pgd_value = 0x1234067;
        if (page == 0 || page == 3 || page == 4)
            info->x86_ia32e.pte_value = protnone((0x500 + page) << 12);
        return VMI_FAILURE;
    };
    const auto map = [&](unsigned long* pfns, size_t count, void** to)
    {
        for (size_t i = 0; i < count; i++)
            if (pfns[i] == 0x503)       // no memory behind it
                return false;
        for (size_t i = 0; i < count; i++)
        {
            asked.push_back(pfns[i]);
            to[i] = &own[pfns[i] & 7];
        }
        return true;
    };
    ck_assert_uint_eq(map_protected_pages(lookup, map, VA, pages.data(), pages.size()), 2);
    ck_assert(pages[0] == &own[0] && pages[1] == &memory && !pages[2] && !pages[3] && pages[4] == &own[4] && !pages[5]);
    ck_assert_uint_eq(asked.size(), 2);
    // The tables that are not there are passed over whole
    ck_assert_uint_le(looks, 516);
}
END_TEST

static Suite* memdump_suite(void)
{
    Suite* s = suite_create("memdump");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_module_list_ordinary);
    tcase_add_test(tc_core, test_module_list_without_end);
    tcase_add_test(tc_core, test_absent_memory_takes_no_room);
    tcase_add_test(tc_core, test_memory_takes_room);
    tcase_add_test(tc_core, test_page_that_cannot_be_mapped);
    tcase_add_test(tc_core, test_large_region_is_cut_a_few_times);
    tcase_add_test(tc_core, test_files_have_a_limit);
    tcase_add_test(tc_core, test_protected_page_is_in_memory);
    tcase_add_test(tc_core, test_protected_pages_are_dumped);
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
