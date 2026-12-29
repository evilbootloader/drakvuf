#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <cstdlib>
#include <unistd.h>

#include <glib.h>

#include <libdrakvuf/libdrakvuf.h>
#include "dump_limits.h"
#include "win_private.h"

#include <check.h>

using namespace procdump2_ns;

// Where the plugin's own writer makes its file, before the test's takes its place
static std::string directory;

// A disk that is full after so many bytes
struct small_disk : public ProcdumpWriter
{
    size_t left;
    bool flushes = true;

    explicit small_disk(size_t room) : left(room) {}

    bool do_append(uint8_t const*, size_t size) override
    {
        if (size > left)
            return false;
        left -= size;
        return true;
    }

    bool finish() override
    {
        return flushes;
    }
};

// A dump of 8 KiB as the plugin leaves it to finish_task()
static std::unique_ptr<win_procdump2_ctx> dump(size_t room = 8192)
{
    auto ctx = std::make_unique<win_procdump2_ctx>(false, 0, "a.exe", 1, 0, directory, DUMP_COMPRESSION_NONE, "FinishAnalysis");
    ctx->writer = std::make_unique<small_disk>(room);
    uint8_t page[4096] = {};
    ctx->size = 2 * sizeof(page);
    ctx->writer->append(page, sizeof(page));
    ctx->writer->append(page, sizeof(page));
    ctx->copied_all = true;
    ctx->stage(procdump_stage::finished);
    return ctx;
}

START_TEST(test_whole_dump_is_a_success)
{
    auto ctx = dump();
    ctx->close(false);
    ck_assert_str_eq(ctx->status(), "Success");
    ck_assert(!ctx->missing);

    // The time was over right after the last page
    ctx = dump();
    ctx->close(true);
    ck_assert_str_eq(ctx->status(), "Success");

    // A process that has no memory any more
    ctx = dump();
    ctx->size = 0;
    ctx->copied_all = false;
    ctx->close(false);
    ck_assert_str_eq(ctx->status(), "Empty");
    ck_assert(!ctx->missing);
}
END_TEST

START_TEST(test_cut_dump_is_no_success)
{
    // The deadline, in the middle of the copy and before it
    auto ctx = dump();
    ctx->copied_all = false;
    ctx->close(true);
    ck_assert_str_eq(ctx->status(), "Truncated");
    ck_assert_str_eq(ctx->missing, "the time for the dumps was over");
    ctx = dump();
    ctx->size = 0;
    ctx->copied_all = false;
    ctx->close(true);
    ck_assert_str_eq(ctx->status(), "Empty");
    ck_assert(ctx->missing);

    // Another process resumed the target until the plugin let it go
    ctx = dump();
    ctx->copied_all = false;
    ctx->close(false);
    ck_assert_str_eq(ctx->status(), "Truncated");

    // The disk was full, for a page or for what the compression had left
    ctx = dump(4096);
    ctx->close(false);
    ck_assert_str_eq(ctx->status(), "Truncated");
    ck_assert_uint_eq(ctx->writer->data_size(), 4096);
    ctx = dump();
    static_cast<small_disk*>(ctx->writer.get())->flushes = false;
    ctx->close(false);
    ck_assert_str_eq(ctx->status(), "Truncated");
}
END_TEST

START_TEST(test_waiting_dump_has_no_file)
{
    auto task = [](const std::string& where)
    {
        return std::make_unique<win_procdump2_ctx>(false, 0, "a.exe", 1, 0, where, DUMP_COMPRESSION_GZIP, "TerminateProcess");
    };

    auto ctx = task(directory);
    ck_assert(access(ctx->path.c_str(), F_OK) != 0);
    ck_assert(ctx->open());
    ck_assert_int_eq(access(ctx->path.c_str(), F_OK), 0);

    // One that ends before its copy began leaves an empty one
    unlink(ctx->path.c_str());
    ctx = task(directory);
    ck_assert(ctx->close(true));
    ck_assert_int_eq(access(ctx->path.c_str(), F_OK), 0);

    // No more files can be opened, or there is no room for one
    ctx = task(directory + "/none");
    ck_assert(!ctx->open());
    ck_assert(!ctx->close(false));
}
END_TEST

START_TEST(test_process_is_more_than_its_pid)
{
    process_list dumped;
    const process_key first{ 0xffffe00000100000, 100 };
    ck_assert(!dumped.has(1000, first));
    dumped.add(1000, first);
    ck_assert(dumped.has(1000, first));
    ck_assert(!dumped.has(1001, first));

    // The next one with its PID, in another object or in the same
    ck_assert(!dumped.has(1000, { 0xffffe00000200000, 200 }));
    const process_key second{ first.first, 200 };
    ck_assert(!dumped.has(1000, second));
    dumped.add(1000, second);
    ck_assert(dumped.has(1000, second));

    // One that is dumped at a call that may not end it, and then at one that does
    const process_key third{ first.first, 300 };
    dumped.add(1000, third, false);
    dumped.add(1000, third, false);
    ck_assert_uint_eq(dumped.times(1000, third), 2);
    ck_assert(!dumped.ends(1000, third));
    dumped.add(1000, third, true);
    ck_assert(dumped.ends(1000, third));
    ck_assert(!dumped.ends(1000, second));
}
END_TEST

// A process's page tables, made up out of the pages it has used
struct fake_tables
{
    std::set<addr_t> used;
    size_t lookups = 0;

    void use(addr_t from, size_t pages)
    {
        for (size_t i = 0; i < pages; i++)
            used.insert(from + i * VMI_PS_4KB);
    }

    bool any(addr_t addr, uint64_t span) const
    {
        auto first = used.lower_bound(addr & ~(span - 1));
        return first != used.end() && *first < (addr & ~(span - 1)) + span;
    }

    used_pages pages()
    {
        return used_pages([this](addr_t addr, page_info_t* page)
        {
            lookups++;
            page->x86_ia32e.pml4e_value = any(addr, 512ULL << 30);
            page->x86_ia32e.pdpte_value = any(addr, 1ULL << 30);
            page->x86_ia32e.pgd_value = any(addr, 2ULL << 20);
            page->x86_ia32e.pte_value = any(addr, VMI_PS_4KB);
            return page->x86_ia32e.pte_value != 0;
        });
    }
};

static constexpr addr_t LOW = 0x10000000000, IMAGE = 0x7ff600000000;
static constexpr uint64_t MiB = 1ULL << 20, GiB = 1ULL << 30;

static dump_region reserved(addr_t start, uint64_t size)
{
    return { start, size, false, false, true };
}

START_TEST(test_regions_of_an_ordinary_process)
{
    fake_tables tables;
    tables.use(LOW, 3);
    std::vector<dump_region> regions
    {
        reserved(LOW, MiB),                             // a stack, a few pages of it in use
        reserved(LOW + MiB, 64 * MiB),                  // never touched
        { LOW + GiB, 16 * MiB, false, true, false },    // a file
        { LOW + 2 * GiB, 4096, false, false, false },   // shared with another process
        { IMAGE, 2 * MiB, true, true, false },
    };
    auto pages = tables.pages();
    ck_assert(!limit_regions(regions, pages));

    ck_assert_uint_eq(regions.size(), 4);
    ck_assert_uint_eq(regions[0].start, IMAGE);
    ck_assert_uint_eq(regions[1].start, LOW + 2 * GiB);
    ck_assert_uint_eq(regions[2].start, LOW);
    ck_assert_uint_eq(regions[2].size, MiB);            // as it is, with what was not touched
    ck_assert_uint_eq(regions[3].start, LOW + GiB);
}
END_TEST

START_TEST(test_large_region_is_dumped_where_it_is_used)
{
    // A payload in the middle of a reservation of 4 GiB, and the 2 TiB that control flow guard reserves
    fake_tables tables;
    const addr_t payload = LOW + 3 * GiB + 0x5000, guard = 0x7df500000000;
    tables.use(payload, 40);
    tables.use(guard + 700 * GiB, 1);
    tables.use(guard + 1900 * GiB, 2);
    std::vector<dump_region> regions{ reserved(LOW, 4 * GiB), { guard, 2048 * GiB, false, false, false } };
    auto pages = tables.pages();

    ck_assert(!limit_regions(regions, pages));
    ck_assert_uint_eq(regions.size(), 3);
    ck_assert_uint_eq(regions[0].start, guard + 700 * GiB);
    ck_assert_uint_eq(regions[2].start, payload);
    ck_assert_uint_eq(regions[2].size, 40 * VMI_PS_4KB);
    ck_assert_uint_lt(tables.lookups, 20000);

    // An image is one range, large or not
    regions = { { IMAGE, 300 * MiB, true, true, false } };
    ck_assert(!limit_regions(regions, pages));
    ck_assert_uint_eq(regions.size(), 1);
    ck_assert_uint_eq(regions[0].size, 300 * MiB);
}
END_TEST

START_TEST(test_empty_regions_do_not_keep_the_code_out)
{
    // More than a dump holds, at lower addresses than the program and its payload, with a page in use in each
    fake_tables tables;
    std::vector<dump_region> regions;
    for (int i = 0; i < 16; i++)
    {
        tables.use(LOW + i * 256 * MiB, 1);
        regions.push_back(reserved(LOW + i * 256 * MiB, 256 * MiB));
    }
    regions.push_back(reserved(LOW + 64 * GiB, MiB));
    tables.use(LOW + 64 * GiB, 256);
    regions.push_back({ IMAGE, 2 * MiB, true, true, false });
    auto pages = tables.pages();

    ck_assert(limit_regions(regions, pages));
    ck_assert_uint_eq(regions[0].start, IMAGE);
    ck_assert_uint_eq(regions[1].start, LOW + 64 * GiB);
    uint64_t total = 0;
    for (const auto& region : regions)
        total += region.size;
    ck_assert_uint_eq(total, MAX_DUMP_BYTES);
}
END_TEST

START_TEST(test_page_tables_without_end)
{
    // A table for each 2 MiB of 2 TiB, and nothing in it: 500 million lookups
    size_t lookups = 0;
    used_pages pages([&](addr_t, page_info_t* page)
    {
        lookups++;
        page->x86_ia32e.pml4e_value = page->x86_ia32e.pdpte_value = page->x86_ia32e.pgd_value = 1;
        return false;
    });
    std::vector<dump_region> regions{ reserved(LOW, 2048 * GiB), reserved(LOW + 4096 * GiB, 2048 * GiB) };

    ck_assert(limit_regions(regions, pages));
    ck_assert_uint_le(lookups, 1 << 20);
    ck_assert_uint_eq(regions.size(), 1);
    ck_assert_uint_eq(regions[0].size, MAX_DUMP_BYTES);
}
END_TEST

START_TEST(test_mappings_of_a_linux_process)
{
    // Fifty thousand libraries are not too many, and neither is the longest list that the ELF headers can count
    mapping_limits limits;
    for (size_t i = 0; i < MAX_MAPPINGS; i++)
    {
        ck_assert(limits.take_mapping());
        ck_assert(limits.room_for_name());
        limits.name_bytes += 200;
    }
    ck_assert(!limits.cut);
    ck_assert(!limits.take_mapping());
    ck_assert(limits.cut);

    // One file with the longest path there is, mapped again and again
    limits = {};
    size_t names = 0;
    while (limits.take_mapping())
        if (limits.room_for_name())
        {
            limits.name_bytes += 65536;
            names++;
        }
    ck_assert_uint_eq(names, 256);
    ck_assert_uint_eq(limits.mappings, MAX_MAPPINGS);

    // A node of the maple tree that is its own child
    limits = {};
    unsigned entered = 0;
    while (limits.enter_node())
        entered++;
    ck_assert_uint_eq(entered, 31);
    ck_assert(limits.cut);
    limits.leave_node();
    limits.cut = false;
    ck_assert(limits.enter_node());

    // A mapping that is its own next one
    limits = {};
    while (limits.visit());
    ck_assert_uint_eq(limits.visited, MAX_VISITED);
}
END_TEST

static Suite* procdump2_suite(void)
{
    Suite* s = suite_create("procdump2");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_whole_dump_is_a_success);
    tcase_add_test(tc_core, test_cut_dump_is_no_success);
    tcase_add_test(tc_core, test_waiting_dump_has_no_file);
    tcase_add_test(tc_core, test_process_is_more_than_its_pid);
    tcase_add_test(tc_core, test_regions_of_an_ordinary_process);
    tcase_add_test(tc_core, test_large_region_is_dumped_where_it_is_used);
    tcase_add_test(tc_core, test_empty_regions_do_not_keep_the_code_out);
    tcase_add_test(tc_core, test_page_tables_without_end);
    tcase_add_test(tc_core, test_mappings_of_a_linux_process);
    suite_add_tcase(s, tc_core);
    return s;
}

int main(void)
{
    gchar* made = g_dir_make_tmp("procdump2-check-XXXXXX", nullptr);
    if (!made)
        return EXIT_FAILURE;
    directory = made;
    g_free(made);

    SRunner* sr = srunner_create(procdump2_suite());

    srunner_run_all(sr, CK_NORMAL);
    unlink((directory + "/procdump.0").c_str());
    rmdir(directory.c_str());
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return number_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
