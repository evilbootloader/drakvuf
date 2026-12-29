#include <memory>
#include <vector>

#include "plugins/output_format.h"
#include "plugins/helpers/return_hooks.h"
#include "plugins/unixsocketmon/sockaddr.h"

// Last: its macro `fail` is a member's name in the C++ streams
#include <check.h>

START_TEST(test_return_hooks)
{
    return_hooks<int> hooks;
    const auto id = [](uint64_t thread, uint64_t from)
    {
        return std::make_pair(thread, from);
    };

    // Calls that return
    for (int i = 0; i < 100000; i++)
    {
        ck_assert(!hooks.add(id(i % 7, 0x1000), std::make_unique<int>(i)));
        hooks.erase(id(i % 7, 0x1000));
    }
    ck_assert(hooks.size() == 0);

    // The same thread from the same place again: the one before was left
    ck_assert(!hooks.add(id(1, 0x1000), std::make_unique<int>(1)));
    ck_assert(!hooks.add(id(1, 0x1000), std::make_unique<int>(2)));
    ck_assert(hooks.size() == 1);
    hooks.erase(id(2, 0x1000));
    ck_assert(hooks.size() == 1);
    hooks.erase(id(1, 0x1000));

    // Calls that never do, each from another place
    size_t dropped = 0;
    for (int i = 0; i < 100000; i++)
    {
        dropped += hooks.add(id(1, 0x1000 + i), std::make_unique<int>(i));
        ck_assert(hooks.size() <= return_hooks<int>::max_pending);
    }
    ck_assert(dropped + hooks.size() == 100000);

    // The oldest went, the newest is there
    const size_t left = hooks.size();
    hooks.erase(id(1, 0x1000));
    ck_assert(hooks.size() == left);
    hooks.erase(id(1, 0x1000 + 99999));
    ck_assert(hooks.size() == left - 1);
}
END_TEST

static std::string say(const socket_address& a)
{
    if (!a.given)
        return "none";
    if (a.unread_family >= 0)
        return "family " + std::to_string(a.unread_family);
    return a.path.empty() ? a.ip + ":" + std::to_string(a.port) : a.path;
}

START_TEST(test_address)
{
    const auto v4 = [](uint8_t family)
    {
        return std::vector<uint8_t> { family, 0, 0, 53, 203, 0, 113, 7, 0, 0, 0, 0, 0, 0, 0, 0 };
    };
    const auto v6 = [](uint8_t family)
    {
        std::vector<uint8_t> a { family, 0, 0, 53, 0, 0, 0, 0, 0x20, 0x01, 0x0d, 0xb8 };
        a.resize(28);
        a[23] = 7;
        return a;
    };
    const auto read = [](const std::vector<uint8_t>& a, int family, int type, address_use use)
    {
        return say(read_address(a.data(), a.size(), family, type, use));
    };

    ck_assert(read(v4(AF_INET), AF_INET, SOCK_DGRAM, address_use::send) == "203.0.113.7:53");
    ck_assert(read(v6(AF_INET6), AF_INET6, SOCK_DGRAM, address_use::send) == "2001:db8::7:53");
    ck_assert(read(v4(AF_INET), AF_INET6, SOCK_DGRAM, address_use::send) == "203.0.113.7:53");

    // Family 0 as each of the kernel's functions takes it
    ck_assert(read(v4(0), AF_INET, SOCK_DGRAM, address_use::send) == "203.0.113.7:53");
    ck_assert(read(v4(0), AF_INET, SOCK_RAW, address_use::send) == "203.0.113.7:53");
    ck_assert(read(v4(0), AF_INET, 0, address_use::send) == "203.0.113.7:53");
    ck_assert(read(v4(0), AF_INET, SOCK_STREAM, address_use::send) == "family 0");
    ck_assert(read(v4(0), AF_INET, SOCK_DGRAM, address_use::bind) == "203.0.113.7:53");
    ck_assert(read(v4(0), AF_INET, SOCK_DGRAM, address_use::connect) == "family 0");
    ck_assert(read(v6(0), AF_INET6, SOCK_DGRAM, address_use::send) == "none");
    ck_assert(read(v6(0), AF_INET6, SOCK_RAW, address_use::send) == "2001:db8::7:53");

    // What has no text here is said, and what is too short is nowhere read past its end
    ck_assert(read(v4(99), AF_INET, SOCK_DGRAM, address_use::send) == "family 99");
    ck_assert(read({ AF_INET, 0, 0, 53 }, AF_INET, SOCK_DGRAM, address_use::send) == "family 2");
    ck_assert(read({ 2 }, AF_INET, SOCK_DGRAM, address_use::send) == "none");

    ck_assert(read({ AF_LOCAL, 0, '/', 'a', 0, 'b' }, AF_LOCAL, SOCK_DGRAM, address_use::connect) == "/a");
    ck_assert(read({ AF_LOCAL, 0, 0, 'a', 0, 'b' }, AF_LOCAL, SOCK_DGRAM, address_use::connect) == "@a@b");
}
END_TEST

static Suite* unixsocketmon_suite(void)
{
    Suite* s = suite_create("unixsocketmon");
    TCase* tc_core = tcase_create("Core");

    tcase_add_test(tc_core, test_return_hooks);
    tcase_add_test(tc_core, test_address);
    suite_add_tcase(s, tc_core);
    return s;
}

int main(void)
{
    int number_failed;
    SRunner* sr = srunner_create(unixsocketmon_suite());

    srunner_run_all(sr, CK_ENV);
    number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
