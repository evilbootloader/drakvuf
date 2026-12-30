#include "linux_names.h"
#include "win_acl.h"
#include "plugins/helpers/object_attributes.h"

#include <sys/mman.h>

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <check.h>

using bytes = std::vector<uint8_t>;

// An entry that lets one SID have everything. `size` is what its header says.
static bytes ace(uint8_t type, uint16_t size, const std::vector<uint32_t>& authorities)
{
    bytes made = { type, 0, static_cast<uint8_t>(size), static_cast<uint8_t>(size >> 8), 0, 0, 0, 0x10 };
    const bytes sid = { 1, static_cast<uint8_t>(authorities.size()), 0, 0, 0, 0, 0, 5 };
    made.insert(made.end(), sid.begin(), sid.end());
    for (uint32_t authority : authorities)
        for (int i = 0; i < 4; i++)
            made.push_back(authority >> 8 * i);
    return made;
}

static bytes operator+(bytes a, const bytes& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// With nothing after it that could be read
static std::string parse(const bytes& aces, size_t count)
{
    static const size_t PAGE = 4096, SIZE = 32 * PAGE;
    static uint8_t* const area = static_cast<uint8_t*>(mmap(nullptr, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    ck_assert(area != MAP_FAILED);
    ck_assert_int_eq(mprotect(area + SIZE - PAGE, PAGE, PROT_NONE), 0);
    uint8_t* const at = area + SIZE - PAGE - aces.size();
    if (!aces.empty())
        memcpy(at, aces.data(), aces.size());
    return parse_acl(at, aces.size(), count, "Dacl", OUTPUT_JSON);
}

static void same(const std::string& is, const std::string& should)
{
    ck_assert_str_eq(is.c_str(), should.c_str());
}

static std::string entry(const std::string& type, const std::string& mask, const std::string& sid)
{
    return "{\"Type\" : \"" + type + "\",\"AccessMask\" : \"" + mask + "\",\"SID\" : \"" + sid + "\"}";
}

static const std::string ALLOWED = entry("ACCESS_ALLOWED_ACE_TYPE", "GENERIC_ALL", "S-1-5-21-7");

START_TEST(test_list_is_whole)
{
    const auto one = ace(0, 24, { 21, 7 });
    same(parse(one, 1), "\"Dacl\": [" + ALLOWED + "]");
    same(parse(one + one, 2), "\"Dacl\": [" + ALLOWED + "," + ALLOWED + "]");
    // Room after the last one, and an entry with more than its SID
    same(parse(one + bytes(300), 1), "\"Dacl\": [" + ALLOWED + "]");
    same(parse(ace(0, 32, { 21, 7 }) + bytes(8) + one, 2), "\"Dacl\": [" + ALLOWED + "," + ALLOWED + "]");
    // Nobody may do anything
    same(parse({}, 0), "\"Dacl\": []");
}
END_TEST

START_TEST(test_entry_is_not_read_past_its_end)
{
    const auto one = ace(0, 24, { 21, 7 });
    const auto missing = [](int n)
    {
        return entry("(" + std::to_string(n) + " not read)", "", "");
    };

    // Every length that the list can have in its last entry
    for (size_t size = 0; size < one.size(); size++)
        same(parse(one + bytes(one.begin(), one.begin() + size), 2), "\"Dacl\": [" + ALLOWED + "," + missing(1) + "]");
    // An entry that says it is shorter than its type, longer than the list, or nothing
    same(parse(ace(0, 4, { 21, 7 }), 3), "\"Dacl\": [" + missing(3) + "]");
    same(parse(ace(0, 25, { 21, 7 }), 1), "\"Dacl\": [" + missing(1) + "]");
    same(parse(ace(0, 0, { 21, 7 }), 1), "\"Dacl\": [" + missing(1) + "]");
    // One with two GUIDs, whose SID is further on
    same(parse(ace(5, 24, { 21, 7 }), 1), "\"Dacl\": [" + missing(1) + "]");
    // A SID with more parts than the entry has
    auto longer = one;
    longer[9] = 255;
    same(parse(longer, 1), "\"Dacl\": [" + ALLOWED + "]");
    // Not in memory
    same(parse_acl(nullptr, 0, 2, "Dacl", OUTPUT_JSON), "\"Dacl\": [" + missing(2) + "]");
}
END_TEST

START_TEST(test_list_has_a_limit)
{
    bytes many;
    for (int i = 0; i < 2000; i++)
        many = std::move(many) + ace(0, 24, { 21, 7 });
    const auto text = parse(many, 2000);
    ck_assert_uint_lt(text.size(), (MAX_ACES + 1) * 100);
    ck_assert(text.find("(1744 not read)") != std::string::npos);
    ck_assert(parse(many, MAX_ACES).find("not read") == std::string::npos);
}
END_TEST

START_TEST(test_name_has_its_counted_length)
{
    using object_attributes_detail::counted_name;
    same(counted_name("Run", 3), "Run");
    same(counted_name("Run\0hidden", 10), "Run\u2400hidden");
    same(counted_name("\0Run\0", 5), "\u2400Run\u2400");
    same(counted_name("Run", 0), "");
    same(counted_name(nullptr, 5), "");
}
END_TEST

// What became of a call's names between its entry and the kernel's own copies of them
START_TEST(test_kernel_s_copy_of_a_name)
{
    call_names names;
    ck_assert(names.empty() && !names.wants_any() && !names.to_correct());
    names.add(0x1000, "/tmp/a");
    names.add(0x2000, {});          // not in memory
    ck_assert(names.unread() && names.wants(0x1000) && !names.wants(0x3000) && !names.wants(0));

    names.copied(0x3000, "/tmp/of another");
    names.copied(0x1000, "/tmp/a");
    ck_assert(!names.to_correct() && names.wants_any() && !names.wants(0x1000));
    names.copied(0x2000, "/tmp/b");
    ck_assert(names.to_correct() && !names.unread() && !names.wants_any());
    same(*names.text(0), "/tmp/a");
    same(*names.text(1), "/tmp/b");
    ck_assert(!names.replaced(0) && !names.replaced(1) && !names.replaced(2) && !names.text(2));

    // The same in the kernel: nothing to say
    call_names ordinary;
    ordinary.add(0x1000, "/tmp/a");
    ordinary.copied(0x1000, "/tmp/a");
    ck_assert(!ordinary.to_correct());

    // One address for both, written to between the copies. A second look at one changes nothing
    call_names both;
    both.add(0x1000, "/tmp/a");
    both.add(0x1000, "/tmp/a");
    both.copied(0x1000, "/tmp/a");
    both.copied(0x1000, "/tmp/c");
    both.copied(0x1000, "/tmp/d");
    ck_assert(both.to_correct() && !both.replaced(0));
    same(*both.replaced(1), "/tmp/a");
    same(*both.text(1), "/tmp/c");

    // A name that was not given is none that is missing
    call_names none;
    none.add(0, {});
    ck_assert(!none.unread() && !none.wants_any() && !none.wants(0));

    const size_t before = both.heap_bytes();
    call_names large;
    large.add(0x1000, std::string(4096, 'n'));
    ck_assert_uint_lt(4096, large.heap_bytes());
    ck_assert_uint_lt(before, 4096);
}
END_TEST

static Suite* filetracer_suite(void)
{
    Suite* s = suite_create("filetracer");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_list_is_whole);
    tcase_add_test(tc_core, test_entry_is_not_read_past_its_end);
    tcase_add_test(tc_core, test_list_has_a_limit);
    tcase_add_test(tc_core, test_name_has_its_counted_length);
    tcase_add_test(tc_core, test_kernel_s_copy_of_a_name);
    suite_add_tcase(s, tc_core);
    return s;
}

int main(void)
{
    SRunner* sr = srunner_create(filetracer_suite());
    srunner_run_all(sr, CK_NORMAL);
    const int failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
