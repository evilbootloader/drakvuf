#include "linux_syscalls.h"
#include "linux_private.h"

#include <stdlib.h>

#include <check.h>

// What the guest's read() returned becomes the length of a copy into a buffer of FILE_BUF_SIZE bytes
START_TEST(test_read_length_is_bounded)
{
    struct linux_injector injector = { 0 };
    x86_registers_t regs = { 0 };

    regs.rax = 0;
    ck_assert(call_read_syscall_cb(&injector, &regs));
    ck_assert_uint_eq(injector.buffer.len, 0);

    regs.rax = FILE_BUF_SIZE;
    ck_assert(call_read_syscall_cb(&injector, &regs));
    ck_assert_uint_eq(injector.buffer.len, FILE_BUF_SIZE);

    const uint64_t forged[] = { FILE_BUF_SIZE + 1, 0x7fffffff, 0x100000000ULL, 0x7fffffffffffffffULL, 0x8000000000000000ULL };
    for (size_t i = 0; i < sizeof(forged) / sizeof(forged[0]); i++)
    {
        injector.buffer.len = 7;
        regs.rax = forged[i];
        ck_assert(!call_read_syscall_cb(&injector, &regs));
        ck_assert_uint_eq(injector.buffer.len, 7);
    }

    // An error number is refused as before
    regs.rax = -5;
    ck_assert(!call_read_syscall_cb(&injector, &regs));
}
END_TEST

// And how often it returns something is up to the guest, too
START_TEST(test_read_file_is_bounded)
{
    struct linux_injector injector = { 0 };
    x86_registers_t regs = { .rax = FILE_BUF_SIZE };

    injector.buffer.total_processed = READ_FILE_MAX - FILE_BUF_SIZE;
    ck_assert(call_read_syscall_cb(&injector, &regs));
    injector.buffer.total_processed += injector.buffer.len;

    // Its end is still seen
    regs.rax = 0;
    ck_assert(call_read_syscall_cb(&injector, &regs));
    regs.rax = 1;
    ck_assert(!call_read_syscall_cb(&injector, &regs));
}
END_TEST

int main(void)
{
    Suite* s = suite_create("linux injector");
    TCase* tc_core = tcase_create("Core");
    tcase_add_test(tc_core, test_read_length_is_bounded);
    tcase_add_test(tc_core, test_read_file_is_bounded);
    suite_add_tcase(s, tc_core);

    SRunner* sr = srunner_create(s);
    srunner_run_all(sr, CK_NORMAL);
    int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);

    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
