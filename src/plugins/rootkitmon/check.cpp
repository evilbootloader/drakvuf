#include "guest_structs.h"

#include <cstdlib>
#include <map>

#include <check.h>

using namespace rootkitmon_ns;

static constexpr addr_t BASE = 0xfffff80000000000;

// The first page of a driver, with what the test wants to be wrong in it
static pe_header_page_t make_header(uint32_t e_lfanew, uint16_t num_sections, uint16_t size_optional_header = 240)
{
    pe_header_page_t page{};
    dos_header_t dos{};
    dos.e_lfanew = e_lfanew;
    memcpy(page.data(), &dos, sizeof(dos));

    file_header_t file{};
    file.num_sections = num_sections;
    file.size_optional_header = size_optional_header;
    const size_t at = (size_t)e_lfanew + 4;
    if (at + sizeof(file) <= page.size())
        memcpy(page.data() + at, &file, sizeof(file));

    for (size_t i = 0; i < num_sections; i++)
    {
        section_header_t section{};
        section.virtual_address = 0x1000 * (i + 1);
        section.virtual_size = 0x234;
        section.characteristics = mem_not_paged | (i == 1 ? mem_write : mem_execute);
        const size_t to = at + sizeof(file) + size_optional_header + i * sizeof(section);
        if (to + sizeof(section) > page.size())
            break;
        memcpy(page.data() + to, &section, sizeof(section));
    }
    return page;
}

START_TEST(test_pe_sections_ordinary)
{
    auto sections = get_pe_sections(make_header(0xf8, 3), BASE);

    // The second is writable
    ck_assert_uint_eq(sections.size(), 2);
    ck_assert_uint_eq(sections[0].first, BASE + 0x1000);
    ck_assert_uint_eq(sections[0].second, 0x1000);
    ck_assert_uint_eq(sections[1].first, BASE + 0x3000);

    // As many as the page has room for: 0xf8 + 24 + 240 + 89 * 40 = 4072
    ck_assert_uint_eq(get_pe_sections(make_header(0xf8, 89), BASE).size(), 88);
}
END_TEST

// Each of these is a number a driver in the guest can write into its own header
START_TEST(test_pe_sections_outside_the_page)
{
    ck_assert(get_pe_sections(make_header(0xf8, 90), BASE).empty());
    ck_assert(get_pe_sections(make_header(0xf8, 0xffff), BASE).empty());
    ck_assert(get_pe_sections(make_header(0xf8, 1, 0xffff), BASE).empty());
    ck_assert(get_pe_sections(make_header(0xff0, 1), BASE).empty());
    ck_assert(get_pe_sections(make_header(0x1000, 1), BASE).empty());
    ck_assert(get_pe_sections(make_header(0x7fffffff, 1), BASE).empty());
    ck_assert(get_pe_sections(make_header(0xffffffff, 1), BASE).empty());
}
END_TEST

// Links as a driver can write them: entry -> the next one
using links_t = std::map<addr_t, addr_t>;

static walk_end walk(const links_t& links, addr_t head, size_t& left, std::vector<addr_t>& seen)
{
    auto next = [&](addr_t entry, addr_t* to)
    {
        auto link = links.find(entry);
        if (link == links.end())
            return false;
        *to = link->second;
        return true;
    };
    return walk_guest_list(links.at(head), head, left, next, [&](addr_t entry)
    {
        seen.push_back(entry);
    });
}

START_TEST(test_guest_list)
{
    const addr_t head = 0x100;
    std::vector<addr_t> seen;

    // To zero, as the devices of a driver, and back to the head, as a LIST_ENTRY
    size_t left = 10;
    ck_assert(walk({ { head, 1 }, { 1, 2 }, { 2, 0 } }, head, left, seen) == walk_end::complete);
    ck_assert(seen == std::vector<addr_t>({ 1, 2 }));
    ck_assert(walk({ { head, 1 }, { 1, 2 }, { 2, head } }, head, left, seen) == walk_end::complete);
    ck_assert_uint_eq(left, 6);     // counted over both
    ck_assert(walk({ { head, head } }, head, left, seen) == walk_end::complete);

    // As many as there may be is not too many
    seen.clear();
    left = 2;
    ck_assert(walk({ { head, 1 }, { 1, 2 }, { 2, 0 } }, head, left, seen) == walk_end::complete);

    // An entry whose link is itself, and a cycle that the head is not in
    seen.clear();
    left = MAX_DRIVER_DEVICES;
    ck_assert(walk({ { head, 1 }, { 1, 1 } }, head, left, seen) == walk_end::endless);
    ck_assert_uint_eq(seen.size(), MAX_DRIVER_DEVICES);
    left = 100;
    ck_assert(walk({ { head, 1 }, { 1, 2 }, { 2, 3 }, { 3, 2 } }, head, left, seen) == walk_end::endless);
    ck_assert_uint_eq(left, 0);

    // A link to nowhere: the entry before it is seen
    seen.clear();
    left = 10;
    ck_assert(walk({ { head, 1 }, { 1, 0xdead } }, head, left, seen) == walk_end::unreadable);
    ck_assert(seen == std::vector<addr_t>({ 1, 0xdead }));
}
END_TEST

static bool same(uint64_t was, uint64_t is)
{
    gdt_entry_t a{ was }, b{ is };
    return lasting_part(a) == lasting_part(b);
}

START_TEST(test_descriptor_that_the_guest_changes_itself)
{
    // The TEB's for 32-bit programs: another thread's, and used
    ck_assert(same(0x0040f20000003c00, 0x0040f30000003c00));
    ck_assert(same(0x0040f30000003c00, 0x7f40f34512343c00));
    // Ring 0's code, used, and the task's, running
    ck_assert(same(0x00209a0000000000, 0x00209b0000000000));
    ck_assert(same(0x01008900a0000067, 0x01008b00a0000067));
}
END_TEST

START_TEST(test_descriptor_that_a_driver_changes)
{
    const uint64_t code = 0x00209b0000000000, teb = 0x0040f30000003c00, task = 0x01008b00a0000067;
    ck_assert(!same(code, code | 0x0000600000000000));      // for ring 3
    ck_assert(!same(code, 0x0000ec0000100000));             // a call gate
    ck_assert(!same(code, code | 0x0000000012340000));      // another base
    ck_assert(!same(teb, teb & ~0x0000600000000000));       // in ring 0
    ck_assert(!same(teb, teb | 0x0000080000000000));        // code
    ck_assert(!same(teb, teb | 0x000f00000000ffff));        // without a limit
    ck_assert(!same(task, task + 0x10000));                 // another task state segment: its stacks
}
END_TEST

static Suite* rootkitmon_suite(void)
{
    Suite* s = suite_create("rootkitmon");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_pe_sections_ordinary);
    tcase_add_test(tc_core, test_pe_sections_outside_the_page);
    tcase_add_test(tc_core, test_guest_list);
    tcase_add_test(tc_core, test_descriptor_that_the_guest_changes_itself);
    tcase_add_test(tc_core, test_descriptor_that_a_driver_changes);
    suite_add_tcase(s, tc_core);
    return s;
}

int main(void)
{
    SRunner* sr = srunner_create(rootkitmon_suite());

    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return number_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
