#include "guest_structs.h"

#include <cstdlib>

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

static Suite* rootkitmon_suite(void)
{
    Suite* s = suite_create("rootkitmon");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_pe_sections_ordinary);
    tcase_add_test(tc_core, test_pe_sections_outside_the_page);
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
