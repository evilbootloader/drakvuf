#include "value_text.h"

#include <cstdlib>

#include <check.h>

START_TEST(test_value_data)
{
    const uint8_t data[] = { 0x00, 0x4d, 0x5a, 0xff };
    ck_assert(hex_text(data, sizeof(data)) == "00 4d 5a ff");
    ck_assert(hex_text(data, 0) == "");
    ck_assert((hex_text(data, 2) + cut_mark(2, 4294967295, "bytes")) == "00 4d (cut: 2 of 4294967295 bytes)");
}
END_TEST

START_TEST(test_value_names)
{
    size_t reads = 0;
    auto names = [&](uint32_t readable, size_t length)
    {
        return [&reads, readable, length](uint32_t i, std::string* name)
        {
            reads++;
            name->assign(length, static_cast<char>('a' + i % 26));
            return i < readable;
        };
    };

    ck_assert(join_names(3, names(3, 2)) == "aa,bb,cc");
    ck_assert(join_names(0, names(3, 2)) == "");

    // The first entry that is not there is the last that is looked for
    reads = 0;
    ck_assert(join_names(0xffffffff, names(2, 2)) == "aa,bb");
    ck_assert_uint_eq(reads, 3);

    // A hundred thousand entries, all with one name of 64 KiB: 2.4 MB of the caller's memory
    reads = 0;
    std::string text = join_names(100000, names(100000, 65535));
    ck_assert_uint_le(text.size(), MAX_NAMES_BYTES + 65536 + 100);
    ck_assert_uint_eq(reads, 17);
    ck_assert(text.find(" (cut: 17 of 100000 names)") != std::string::npos);

    // Empty names make no text
    reads = 0;
    join_names(0xffffffff, names(0xffffffff, 0));
    ck_assert_uint_le(reads, MAX_NAMES);
}
END_TEST

static Suite* regmon_suite(void)
{
    Suite* s = suite_create("regmon");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_value_data);
    tcase_add_test(tc_core, test_value_names);
    suite_add_tcase(s, tc_core);
    return s;
}

int main(void)
{
    SRunner* sr = srunner_create(regmon_suite());

    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return number_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
