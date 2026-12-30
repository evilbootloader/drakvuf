#include "plugins/plugins_ex.h"
#include "plugins/helpers/exclude_matcher.h"
#include "plugins/helpers/pending_returns.h"
#include "plugins/helpers/linux_compat_syscall.h"
#include "file_cache.h"
#include "private.h"
#include "linux_copy.h"

#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <check.h>

using namespace fileextractor_ns;

START_TEST(test_buffer_has_one_user)
{
    buffer_pools pools;
    ck_assert_uint_eq(pools.take(), 0);

    // Two files at once: each allocates its own, and a third finds none free
    addr_t first = 0x1000, second = 0x2000;
    pools.add_taken(first);
    ck_assert_uint_eq(pools.take(), 0);
    pools.add_taken(second);
    ck_assert_uint_eq(pools.take(), 0);

    pools.give_back(second);
    ck_assert_uint_eq(second, 0);
    ck_assert_uint_eq(pools.take(), 0x2000);

    // A task without one, or that has given it back already
    pools.give_back(second);
    ck_assert_uint_eq(pools.take(), 0);
}
END_TEST

START_TEST(test_waiting_writes_have_a_limit)
{
    const uint64_t MiB = 1ULL << 20;
    const std::vector<uint8_t> page(4096);
    uint64_t total = 0;
    task_t one{ 4, "a", task_t::task_reason::write, 0 }, other{ 8, "b", task_t::task_reason::write, 0 };

    // An ordinary write, and one that is larger than a file may keep waiting
    ck_assert(one.room_to_defer(MiB, total));
    ck_assert(one.room_to_defer(60 * MiB, total));
    ck_assert(!one.room_to_defer(0xffffffff, total));

    // What the writes to other files hold counts too
    ck_assert(other.room_to_defer(60 * MiB, task_t::DEFERRED_MAX_TOTAL_BYTES - 64 * MiB));
    ck_assert(!other.room_to_defer(60 * MiB, task_t::DEFERRED_MAX_TOTAL_BYTES - 32 * MiB));

    // As long as they wait
    for (int i = 0; i < 256; i++)
        one.defer(i * 4096, page.data(), page.size(), total);
    other.defer(0, page.data(), page.size(), total);
    ck_assert_uint_eq(total, one.deferred_bytes + other.deferred_bytes);
    ck_assert_uint_gt(total, MiB);
    one.forget_deferred(total);
    ck_assert_uint_eq(total, other.deferred_bytes);
    one.forget_deferred(total);
    other.forget_deferred(total);
    ck_assert_uint_eq(total, 0);
}
END_TEST

START_TEST(test_small_waiting_writes_count_whole)
{
    // A byte each: what holds it is many times as large
    const uint8_t byte = 0;
    uint64_t total = 0;
    task_t task{ 4, "a", task_t::task_reason::write, 0 };
    size_t writes = 0;
    while (writes < 2000000 && task.room_to_defer(1, total))
    {
        task.defer(writes, &byte, 1, total);
        writes++;
    }
    ck_assert_uint_lt(writes, 1000000);
    ck_assert_uint_gt(writes, 500000);
}
END_TEST

START_TEST(test_followed_files_have_a_limit)
{
    // Far more than a guest has open, with names of an ordinary length
    followed_files followed;
    for (int i = 0; i < 10000; i++)
    {
        ck_assert(!followed.full(200));
        followed.add(200);
    }

    // As many as there can be, and what goes to make room
    while (!followed.full(200))
        followed.add(200);
    ck_assert_uint_eq(followed.count, MAX_FOLLOWED_FILES);
    size_t gone = 0;
    for (; followed.crowded(); gone++)
        followed.remove(200);
    ck_assert_uint_eq(gone, MAX_FOLLOWED_FILES / 4);
    ck_assert(!followed.full(200));

    // Fewer with the longest names
    followed = {};
    while (!followed.full(98304))
        followed.add(98304);
    ck_assert_uint_lt(followed.count, 1000);
    while (followed.crowded())
        followed.remove(98304);
    ck_assert(!followed.full(98304));
}
END_TEST

// A file of 5 pages in two subsections, with a page that is in no use, one in transition and one paged out
struct cached_file
{
    static constexpr uint64_t AREA = 0xffff900000001000, SIZE = 0x80, FIRST = AREA + SIZE, SECOND = 0xffff900000002000, PTES = 0xffffa00000000000;
    static constexpr file_cache::layout LAYOUT = { SIZE, 0, 8, 0x10, 0x24, 0x2c };

    std::map<uint64_t, uint64_t> words;
    std::map<uint64_t, std::string> frames;

    explicit cached_file(uint32_t unit = 1)
    {
        words[FIRST] = AREA, words[FIRST + 8] = PTES, words[FIRST + 0x10] = SECOND, words[FIRST + 0x24] = 0, words[FIRST + 0x2c] = 3;
        words[SECOND] = AREA, words[SECOND + 8] = PTES + 0x1000, words[SECOND + 0x10] = 0, words[SECOND + 0x24] = 3 * unit, words[SECOND + 0x2c] = 2;
        // Valid, valid and not to be executed, in transition; not in memory, a pointer to another prototype
        words[PTES] = 0x7863, words[PTES + 8] = 0x8a00000000008121, words[PTES + 0x10] = 0x98c0;
        words[PTES + 0x1000] = 0x80, words[PTES + 0x1008] = 0xffff9000abcd0c00;
        for (uint64_t frame = 7; frame <= 9; frame++)
            frames[frame] = std::string(4096, 'a' + frame - 7);
    }
    file_cache open(uint64_t area = AREA)
    {
        return file_cache(LAYOUT, area, [this](uint64_t from, void* to, size_t size)
        {
            const auto it = words.find(from);
            return it != words.end() && memcpy(to, &it->second, size);
        }, [this](uint64_t from, void* to, size_t size)
        {
            const auto it = frames.find(from / 4096);
            return it != frames.end() && memcpy(to, it->second.data() + from % 4096, size);
        });
    }
    static file_cache::found look(file_cache& cache, uint64_t at, const std::string& data)
    {
        return cache.compare(at, reinterpret_cast<const uint8_t*>(data.data()), data.size());
    }
};

START_TEST(test_cached_pages)
{
    using found = file_cache::found;
    for (uint32_t unit = 1; unit <= 8; unit *= 8)
    {
        cached_file file(unit);
        auto cache = file.open();
        // A page of the program's buffer lies across two of the file
        const std::string across = std::string(96, 'a') + std::string(4000, 'b');
        ck_assert(file.look(cache, 4000, across) == found::same);
        ck_assert(file.look(cache, 4001, across) == found::different);
        ck_assert(file.look(cache, 0, "a") == found::same);
        ck_assert(file.look(cache, 3 * 4096 - 1, "c") == found::same);
        ck_assert(file.look(cache, 3 * 4096 - 1, "cd") == found::absent);
        ck_assert(file.look(cache, 3 * 4096 - 1, "xd") == found::different);
        ck_assert(file.look(cache, 4 * 4096, "d") == found::absent);
        ck_assert(file.look(cache, 5 * 4096, "d") == found::absent);
        ck_assert(file.look(cache, ~0ULL, "d") == found::absent);
        // Of the first part again
        ck_assert(file.look(cache, 100, std::string(4096 - 100, 'a')) == found::same);
        // A frame that is beyond the guest's memory
        file.frames.erase(8);
        ck_assert(file.look(cache, 4096, "b") == found::absent);
    }
}
END_TEST

START_TEST(test_cache_that_is_somewhere_else)
{
    using found = file_cache::found;
    cached_file file;
    auto none = file.open(0);
    ck_assert(file.look(none, 0, "a") == found::absent);
    auto other = file.open(cached_file::AREA + 8);
    ck_assert(file.look(other, 0, "a") == found::absent);
    // The second subsection begins where the first one does not end
    file.words[cached_file::SECOND + 0x24] = 5;
    file.words[cached_file::PTES + 0x1000] = 0x7863;
    auto odd = file.open();
    ck_assert(file.look(odd, 0, "a") == found::same);
    ck_assert(file.look(odd, 3 * 4096, "a") == found::absent);
    // A list that a driver has closed to a ring
    cached_file ring;
    ring.words[cached_file::SECOND + 0x10] = cached_file::SECOND;
    auto endless = ring.open();
    ck_assert(ring.look(endless, ~0ULL, "a") == found::absent);

    cache_trust trust;
    for (unsigned i = 1; i < cache_trust::MAX_WRITES; i++)
        ck_assert(!trust.count(false));
    ck_assert(!trust.is_lost());
    ck_assert(trust.count(false));
    ck_assert(trust.is_lost());
    ck_assert(!trust.count(false));
    // One page that was found is enough
    trust = {};
    ck_assert(!trust.count(true));
    for (unsigned i = 0; i < 2 * cache_trust::MAX_WRITES; i++)
        ck_assert(!trust.count(false));
    ck_assert(!trust.is_lost());
}
END_TEST

static std::pair<uint64_t, addr_t> call_of(uint64_t pid, uint64_t tid, addr_t rsp)
{
    return { pid << 32 | tid, rsp };
}

START_TEST(test_calls_that_return_leave_nothing)
{
    using calls_t = pending_returns<std::shared_ptr<int>>;
    calls_t calls;
    auto hook = std::make_shared<int>();

    // As many as a guest has threads, each in a call within a call, with a long name
    for (int round = 0; round < 3; round++)
    {
        for (uint64_t thread = 0; thread < 1000; thread++)
        {
            ck_assert_uint_eq(calls.add(call_of(100, thread, 0x9000), hook, 20000), 0);
            ck_assert_uint_eq(calls.add(call_of(100, thread, 0x8000), hook, 20000), 0);
        }
        ck_assert_uint_eq(calls.size(), 2000);
        for (uint64_t thread = 0; thread < 1000; thread++)
        {
            calls.erase(call_of(100, thread, 0x8000));
            calls.erase(call_of(100, thread, 0x9000));
        }
        ck_assert_uint_eq(calls.size(), 0);
        ck_assert_int_eq(hook.use_count(), 1);
    }
}
END_TEST

START_TEST(test_calls_that_never_return_have_a_limit)
{
    using calls_t = pending_returns<std::shared_ptr<int>>;
    calls_t calls;
    auto hook = std::make_shared<int>();
    size_t dropped = 0;

    // Another thread's call is not the one that goes for them
    ck_assert_uint_eq(calls.add(call_of(4, 1, 0x1000), hook), 0);
    for (addr_t rsp = 0; rsp < 100000; rsp++)
        dropped += calls.add(call_of(100, 7, rsp), hook);
    ck_assert_uint_le(calls.size(), calls_t::MAX_PER_THREAD + 1);
    ck_assert_uint_eq(dropped + calls.size(), 100001);
    calls.erase(call_of(4, 1, 0x1000));
    ck_assert_uint_eq(dropped + calls.size(), 100000);

    // Many threads, and the newest call is always there
    for (uint64_t thread = 1000; thread < 101000; thread++)
        dropped += calls.add(call_of(100, thread, 0x1000), hook);
    ck_assert_uint_le(calls.size(), calls_t::MAX_CALLS);
    ck_assert_uint_eq(dropped + calls.size(), 200000);
    const size_t before = calls.size();
    calls.erase(call_of(100, 100999, 0x1000));
    ck_assert_uint_eq(calls.size(), before - 1);

    // What they hold counts, and a hook is let go with its call
    for (uint64_t thread = 0; thread < 1000; thread++)
        dropped += calls.add(call_of(200, thread, 0x1000), hook, 1 << 20);
    ck_assert_uint_le(calls.size(), calls_t::MAX_BYTES >> 20);
    ck_assert_int_eq(hook.use_count(), 1 + calls.size());
}
END_TEST

START_TEST(test_calls_of_an_ended_process_go)
{
    pending_returns<std::shared_ptr<int>> calls;
    auto hook = std::make_shared<int>();
    for (uint64_t pid = 99; pid <= 101; pid++)
        for (uint64_t thread = 0; thread < 10; thread++)
            ck_assert_uint_eq(calls.add(call_of(pid, thread, 0x1000), hook), 0);
    calls.forget_process(100);
    ck_assert_uint_eq(calls.size(), 20);
    ck_assert_int_eq(hook.use_count(), 21);
    calls.erase(call_of(99, 9, 0x1000));
    calls.erase(call_of(101, 0, 0x1000));
    ck_assert_uint_eq(calls.size(), 18);
}
END_TEST

// A buffer in the guest, a page of which may not be there
struct guest_buffer
{
    addr_t at;
    std::vector<uint8_t> data;
    size_t gone = SIZE_MAX;
    size_t reads = 0;

    buffer_sample sample()
    {
        buffer_sample taken;
        taken.take(at, data.size(), [&](addr_t from, uint8_t* to, size_t size)
        {
            reads++;
            ck_assert(from >= at && from + size <= at + data.size());
            ck_assert_uint_eq(from >> 12, (from + size - 1) >> 12);
            memcpy(to, data.data() + (from - at), size);
            return (from >> 12) - (at >> 12) != gone;
        }, [](size_t below)
        {
            return static_cast<size_t>(rand()) % below;
        });
        return taken;
    }

    // As the pages of it are gone through at the return
    bool same(const buffer_sample& taken) const
    {
        bool same = true;
        size_t from = 0;
        for (size_t page = 0; from < data.size(); page++)
        {
            const size_t size = std::min(data.size() - from, page ? size_t{4096} : 4096 - (at & 4095));
            same = taken.same(page, data.data() + from, size) && same;
            from += size;
        }
        return same;
    }
};

START_TEST(test_changed_buffer_is_seen)
{
    const addr_t places[] = { 0x10000, 0x10ff0 };
    const size_t sizes[] = { 1, 16, 17, 4096, 20000, 3 << 20 };
    for (addr_t at : places)
        for (size_t size : sizes)
        {
            guest_buffer buffer{ at, std::vector<uint8_t>(size, 'a') };
            const auto taken = buffer.sample();
            ck_assert_uint_le(buffer.reads, buffer_sample::MAX_PAGES);
            ck_assert(buffer.same(taken));

            // The first byte, the last one, and all of what is between
            buffer.data.front() = 'b';
            ck_assert(!buffer.same(taken));
            buffer.data.front() = 'a';
            buffer.data.back() = 'b';
            ck_assert(!buffer.same(taken));
            buffer.data.back() = 'a';
            ck_assert(buffer.same(taken));
            if (size > 3 * 4096)
            {
                std::fill(buffer.data.begin() + 4096, buffer.data.end() - 4096, 'b');
                ck_assert(!buffer.same(taken));
            }
        }

    // Not there at the call
    guest_buffer buffer{ 0x10000, std::vector<uint8_t>(20000), 2 };
    ck_assert(!buffer.same(buffer.sample()));
    // Nothing is written
    buffer.data.clear();
    ck_assert(buffer.same(buffer.sample()));
}
END_TEST

START_TEST(test_long_name_is_not_excluded)
{
    const std::string folder = "\\Program Files (x86)\\Microsoft\\EdgeCore\\";
    const char pattern[] = "\\\\Program Files \\(x86\\)\\\\Microsoft\\\\EdgeCore\\\\.*\n";
    gchar* file = nullptr;
    const int fd = g_file_open_tmp(nullptr, &file, nullptr);
    ck_assert(fd >= 0);
    ck_assert_int_eq(write(fd, pattern, strlen(pattern)), strlen(pattern));
    close(fd);
    const exclude_matcher exclude(file, "check");
    unlink(file);
    g_free(file);

    ck_assert(exclude.match(folder + "a.exe"));
    ck_assert(!exclude.match("\\Users\\a.exe"));
    ck_assert(exclude.match(folder + std::string(exclude_matcher::MAX_LENGTH - folder.size(), 'a')));
    // No stack is deep enough for the last one
    ck_assert(!exclude.match(folder + std::string(98304, 'a')));
    ck_assert(!exclude.match(folder + std::string(64 << 20, 'a')));
}
END_TEST

START_TEST(test_linux_holes_do_not_use_up_the_copies)
{
    using room = copy_budget::room;
    copy_budget budget;

    // One byte at the end of what is copied of a file, in more files than MAX_TOTAL_BYTES has room for whole
    for (int i = 0; i < 64; i++)
    {
        uint64_t size = 0, count = 1;
        ck_assert(budget.add(size, MAX_FILE_BYTES - 1, count) == (i < 8 ? room::fits : room::past_holes));
    }
    ck_assert_uint_eq(budget.extracted, 8);

    // A file without holes still has its room, all of it once
    uint64_t size = 0;
    for (int i = 0; i < 3; i++)
    {
        uint64_t count = 16 << 20;
        ck_assert(budget.add(size, 0, count) == room::fits);
    }
    ck_assert_uint_eq(size, 16 << 20);
    ck_assert_uint_eq(budget.extracted, 8 + (16 << 20));

    // Past the end of what is copied of one file: that write alone, and of one across it the part before
    uint64_t count = 4096;
    ck_assert(budget.add(size, MAX_FILE_BYTES, count) == room::past_file);
    ck_assert_uint_eq(count, 0);
    count = 4096;
    ck_assert(budget.add(size, UINT64_MAX - 1, count) == room::past_file);
    ck_assert_uint_eq(count, 0);
    count = 4096;
    ck_assert(budget.add(size, size, count) == room::fits);

    budget = {};
    size = MAX_FILE_BYTES - 10;
    count = 4096;
    ck_assert(budget.add(size, size, count) == room::past_file);
    ck_assert_uint_eq(count, 10);
    ck_assert_uint_eq(size, MAX_FILE_BYTES);

    // The trace's own limit
    budget.extracted = MAX_TOTAL_BYTES - 100;
    size = 0;
    count = 101;
    ck_assert(budget.add(size, 0, count) == room::past_trace);
    ck_assert_uint_eq(size, 0);
}
END_TEST

START_TEST(test_linux_numbers_of_the_64_bit_entry)
{
    bool x32 = true;
    ck_assert_uint_eq(linux_compat::x64_number(1, &x32), 1);
    ck_assert(!x32);

    // The kernel looks at the low half of the register
    ck_assert_uint_eq(linux_compat::x64_number(0xdeadbeef00000012, &x32), 18);
    ck_assert(!x32);

    // x32: write by the number of x86-64, writev and pwritev2 by their own
    ck_assert_uint_eq(linux_compat::x64_number(0x40000001, &x32), 1);
    ck_assert(x32);
    ck_assert_uint_eq(linux_compat::x64_number(0xdeadbeef40000204, &x32), 20);
    ck_assert(x32);
    ck_assert_uint_eq(linux_compat::x64_number(0x40000223, &x32), 328);

    // mprotect, and rt_sigaction by x32's first own number
    ck_assert_uint_eq(linux_compat::x64_number(0x4000000a, &x32), 10);
    ck_assert(x32);
    ck_assert_uint_eq(linux_compat::x64_number(0x40000200, &x32), 13);

    // Not a syscall of either: -1 is what a tracer writes to have none run
    ck_assert_uint_eq(linux_compat::x64_number(0xffffffffffffffff, &x32), 0xffffffff);
    ck_assert(!x32);
}
END_TEST

START_TEST(test_linux_32_bit_arguments_of_two_halves)
{
    // pwritev2(fd, iov, iovcnt, pos_low, pos_high, flags)
    uint64_t pwritev2[6] = { 3, 0x8048000, 2, 0xfffff000, 0x2, 0x10 };
    linux_compat::to_x64_args(379, pwritev2);
    ck_assert_uint_eq(pwritev2[3], 0x2fffff000);
    ck_assert_uint_eq(pwritev2[5], 0x10);

    // fallocate(fd, mode, offset_low, offset_high, length_low, length_high)
    uint64_t fallocate[6] = { 3, 1, 0x1000, 0x1, 0x2000, 0x3 };
    linux_compat::to_x64_args(324, fallocate);
    ck_assert_uint_eq(fallocate[1], 1);
    ck_assert_uint_eq(fallocate[2], 0x100001000);
    ck_assert_uint_eq(fallocate[3], 0x300002000);
}
END_TEST

static Suite* fileextractor_suite(void)
{
    Suite* s = suite_create("fileextractor");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_buffer_has_one_user);
    tcase_add_test(tc_core, test_waiting_writes_have_a_limit);
    tcase_add_test(tc_core, test_small_waiting_writes_count_whole);
    tcase_add_test(tc_core, test_followed_files_have_a_limit);
    tcase_add_test(tc_core, test_calls_that_return_leave_nothing);
    tcase_add_test(tc_core, test_calls_that_never_return_have_a_limit);
    tcase_add_test(tc_core, test_calls_of_an_ended_process_go);
    tcase_add_test(tc_core, test_changed_buffer_is_seen);
    tcase_add_test(tc_core, test_long_name_is_not_excluded);
    tcase_add_test(tc_core, test_cached_pages);
    tcase_add_test(tc_core, test_cache_that_is_somewhere_else);
    tcase_add_test(tc_core, test_linux_holes_do_not_use_up_the_copies);
    tcase_add_test(tc_core, test_linux_numbers_of_the_64_bit_entry);
    tcase_add_test(tc_core, test_linux_32_bit_arguments_of_two_halves);
    suite_add_tcase(s, tc_core);
    return s;
}

int main(void)
{
    SRunner* sr = srunner_create(fileextractor_suite());

    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return number_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
