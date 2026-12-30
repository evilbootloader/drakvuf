#include "kernel_copy.h"
#include "value_text.h"

#include <cstdlib>
#include <vector>

#include <check.h>

START_TEST(test_value_data)
{
    const uint8_t data[] = { 0x00, 0x4d, 0x5a, 0xff };
    ck_assert(hex_text(data, sizeof(data)) == "00 4d 5a ff");
    ck_assert(hex_text(data, 0) == "");
    ck_assert((hex_text(data, 2) + cut_mark(2, 4294967295, "bytes")) == "00 4d (cut: 2 of 4294967295 bytes)");
}
END_TEST

static std::vector<uint8_t> utf16(const std::u16string& text)
{
    auto bytes = reinterpret_cast<const uint8_t*>(text.data());
    return { bytes, bytes + text.size() * 2 };
}

START_TEST(test_string_value)
{
    std::string after;
    auto text = [&](const std::u16string& stored, size_t less = 0)
    {
        auto data = utf16(stored);
        return string_text(data.data(), data.size() - less, &after);
    };

    ck_assert(text(std::u16string(u"C:\\a.exe\0", 9)) == "C:\\a.exe");
    ck_assert(after.empty());
    // As many programs store it, without the NUL
    ck_assert(text(u"C:\\a.exe") == "C:\\a.exe");
    ck_assert(after.empty());
    ck_assert(text(u"") == "");
    ck_assert(text(std::u16string(u"a\0\0\0", 4)) == "a");
    ck_assert(after.empty());

    // What the registry editor does not show
    ck_assert(text(std::u16string(u"harmless\0powershell -enc AAAA\0", 29)) == "harmless");
    ck_assert(after == "powershell -enc AAAA");
    ck_assert(text(std::u16string(u"\0\0b\0c", 5)) == "");
    ck_assert(after == "b c");

    ck_assert(text(u"\u00e4\u0416\u4e2d\U0001f600") == "\u00e4\u0416\u4e2d\U0001f600");
    const char16_t half[] = { 0xd83d, u'a', 0xde00, 0xd83d };
    ck_assert(text({ half, 4 }) == "\ufffda\ufffd\ufffd");
    ck_assert(text(u"ab", 1) == "a");
}
END_TEST

START_TEST(test_multi_string_value)
{
    auto text = [](const std::u16string& stored)
    {
        auto data = utf16(stored);
        return strings_text(data.data(), data.size());
    };

    ck_assert(text(std::u16string(u"a\0bc\0\0", 6)) == "'a','bc'");
    ck_assert(text(std::u16string(u"a\0bc\0", 5)) == "'a','bc'");
    ck_assert(text(u"") == "");
    ck_assert(text(std::u16string(u"\0\0", 2)) == "''");
    ck_assert(text(std::u16string(u"a\0\0b\0\0", 6)) == "'a','','b'");
    // The last one goes to the end of the data, not to the next NUL in memory
    ck_assert(text(std::u16string(u"a\0bc", 4)) == "'a','bc'");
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

START_TEST(test_kernel_copy)
{
    // The program's memory is none
    ck_assert(is_kernel_address(0xffffa00012345678, 8));
    ck_assert(is_kernel_address(0xffff800000000000, 8));
    ck_assert(!is_kernel_address(0x7ffff7fff000, 8));
    ck_assert(!is_kernel_address(0xfffffff0, 8));
    ck_assert(!is_kernel_address(0, 8));
    ck_assert(is_kernel_address(0x8a001000, 4));
    ck_assert(!is_kernel_address(0x7ffe1000, 4));

    ck_assert(is_same_value_name("Updater", "Updater"));
    ck_assert(!is_same_value_name("Updater", "Shell"));
    ck_assert(!is_same_value_name("Updater", "(Default)"));
    // L"" with its NUL counted, as some programs name the default value
    ck_assert(is_same_value_name("", "(Default)"));
}
END_TEST

static Suite* regmon_suite(void)
{
    Suite* s = suite_create("regmon");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_value_data);
    tcase_add_test(tc_core, test_string_value);
    tcase_add_test(tc_core, test_multi_string_value);
    tcase_add_test(tc_core, test_value_names);
    tcase_add_test(tc_core, test_kernel_copy);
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
