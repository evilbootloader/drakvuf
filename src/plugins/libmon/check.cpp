#include "module_map.hpp"

#include <cstdlib>
#include <vector>

#include <check.h>

// ck_assert_str_eq() binds its argument to a const char*, so handing it
// .c_str() of a temporary string would dangle. Compare inside instead.
static bool resolves_to(const so_map_t& libs, addr_t addr, const char* expect)
{
    auto found = resolve_module_in(libs, addr);
    return found.has_value() && *found == expect;
}

static loaded_so library(const char* path, addr_t end)
{
    return { std::make_shared<const std::string>(path), end, "" };
}

// A plausible process layout: ld.so high, libc below it, and the main
// executable at the usual PIE base. Extents are the real ones for a
// Debian trixie glibc 2.41, from its PT_LOAD headers.
static so_map_t sample_layout()
{
    return
    {
        { 0x555555554000, library("/bin/cat",                              0x555555558000) },
        { 0x7ffff7c00000, library("/lib/x86_64-linux-gnu/libc.so.6",       0x7ffff7e21000) },
        { 0x7ffff7fc5000, library("/lib64/ld-linux-x86-64.so.2",           0x7ffff7ffc000) },
    };
}

START_TEST(test_resolve_hit)
{
    auto libs = sample_layout();

    // at the load address, inside, and at the last byte
    ck_assert(resolves_to(libs, 0x7ffff7c00000, "/lib/x86_64-linux-gnu/libc.so.6"));
    ck_assert(resolves_to(libs, 0x7ffff7c89d42, "/lib/x86_64-linux-gnu/libc.so.6"));
    ck_assert(resolves_to(libs, 0x7ffff7e20fff, "/lib/x86_64-linux-gnu/libc.so.6"));

    ck_assert(resolves_to(libs, 0x555555554100, "/bin/cat"));
    ck_assert(resolves_to(libs, 0x7ffff7fc5000, "/lib64/ld-linux-x86-64.so.2"));
}
END_TEST

START_TEST(test_resolve_miss)
{
    auto libs = sample_layout();

    // Below everything mapped.
    ck_assert(!resolve_module_in(libs, 0x1000).has_value());

    // One past libc's last byte: the gap before ld.so, which on a real
    // process holds libc's own anonymous mappings and the heap. This is the
    // case a nearest-load-address lookup gets wrong, attributing the whole
    // gap to libc.
    ck_assert(!resolve_module_in(libs, 0x7ffff7e21000).has_value());
    ck_assert(!resolve_module_in(libs, 0x7ffff7f00000).has_value());

    // The gap between the executable and libc.
    ck_assert(!resolve_module_in(libs, 0x555555600000).has_value());

    // Above everything: the stack.
    ck_assert(!resolve_module_in(libs, 0x7ffffffde000).has_value());

    // Nothing mapped at all.
    so_map_t empty;
    ck_assert(!resolve_module_in(empty, 0x7ffff7c00000).has_value());
}
END_TEST

START_TEST(test_resolve_unknown_extent)
{
    // end == 0 means the program headers could not be read, so the lookup
    // falls back to a size cap rather than refusing to attribute anything.
    so_map_t libs
    {
        { 0x7ffff7c00000, library("/lib/x86_64-linux-gnu/libc.so.6", 0) },
    };

    ck_assert(resolves_to(libs, 0x7ffff7c89d42, "/lib/x86_64-linux-gnu/libc.so.6"));

    // Still bounded: past the cap it is something else.
    ck_assert(!resolve_module_in(libs, 0x7ffff7c00000 + MODULE_SPAN_CAP).has_value());
    ck_assert(resolve_module_in(libs, 0x7ffff7c00000 + MODULE_SPAN_CAP - 1).has_value());
}
END_TEST

START_TEST(test_resolve_adjacent)
{
    // Two libraries mapped back to back, which the loader does often enough:
    // the boundary belongs to the second, not the first.
    so_map_t libs
    {
        { 0x7ffff7c00000, library("first.so",  0x7ffff7d00000) },
        { 0x7ffff7d00000, library("second.so", 0x7ffff7e00000) },
    };

    ck_assert(resolves_to(libs, 0x7ffff7cfffff, "first.so"));
    ck_assert(resolves_to(libs, 0x7ffff7d00000, "second.so"));
    ck_assert(!resolve_module_in(libs, 0x7ffff7e00000).has_value());
}
END_TEST

START_TEST(test_forks_share_the_list)
{
    shared_so_map parent;
    parent.own() = sample_layout();
    const so_map_t* list = &*parent;

    // A thousand children, one list
    std::vector<shared_so_map> children(1000, parent);
    for (const auto& child : children)
        ck_assert(&*child == list);

    // One of them loads a library: that is its own business, and the paths stay shared
    children[7].own()[0x7ffff7000000] = library("late.so", 0x7ffff7001000);
    ck_assert_uint_eq(children[7]->size(), 4);
    ck_assert_uint_eq(parent->size(), 3);
    ck_assert(&*parent == list && &*children[8] == list);
    ck_assert(children[7]->at(0x7ffff7c00000).path == parent->at(0x7ffff7c00000).path);

    // The last one that has the list changes it in place
    children.clear();
    parent.own().erase(0x7ffff7c00000);
    ck_assert(&*parent == list);
}
END_TEST

START_TEST(test_executables_share_the_path)
{
    executables_t executables;
    auto run = [&](vmi_pid_t pid, const std::string& path)
    {
        auto kept = executable_path(executables, path);
        if (kept)
            executables[pid] = { 0, 0, kept, 0 };
        return kept != nullptr;
    };

    // The same program again and again, by fork or by exec, is one path
    ck_assert(run(1, "/usr/bin/sleep"));
    ck_assert(run(2, "/usr/bin/cat"));
    for (vmi_pid_t pid = 3; pid < 1000; pid++)
        ck_assert(run(pid, "/usr/bin/sleep"));
    ck_assert(executables[999].path == executables[1].path);
    ck_assert(executables[999].path != executables[2].path);

    // The longest there is, and one that is made up
    ck_assert(run(1000, std::string(256 * 255, 'n')));
    ck_assert(!run(1001, std::string(32 << 20, 'n')));

    // As many of the longest as processes can have
    size_t taken = 0;
    for (vmi_pid_t pid = 2000; pid < 4000; pid++)
        taken += run(pid, std::to_string(pid) + std::string(65000, 'n'));
    ck_assert_uint_gt(taken, 1000);
    ck_assert_uint_le(taken * 65000, MAX_EXECUTABLE_PATHS);
    ck_assert(run(5000, "/usr/bin/cat"));
}
END_TEST

static Suite* module_map_suite(void)
{
    Suite* s = suite_create("libmon module map");
    TCase* tc_core = tcase_create("Core");

    tcase_add_test(tc_core, test_resolve_hit);
    tcase_add_test(tc_core, test_resolve_miss);
    tcase_add_test(tc_core, test_resolve_unknown_extent);
    tcase_add_test(tc_core, test_resolve_adjacent);
    tcase_add_test(tc_core, test_forks_share_the_list);
    tcase_add_test(tc_core, test_executables_share_the_path);
    suite_add_tcase(s, tc_core);

    return s;
}

int main(void)
{
    SRunner* sr = srunner_create(module_map_suite());

    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);

    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
