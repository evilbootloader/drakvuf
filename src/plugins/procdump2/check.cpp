#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <cstdlib>
#include <unistd.h>

#include <glib.h>

#include <libdrakvuf/libdrakvuf.h>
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

static Suite* procdump2_suite(void)
{
    Suite* s = suite_create("procdump2");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_whole_dump_is_a_success);
    tcase_add_test(tc_core, test_cut_dump_is_no_success);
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
