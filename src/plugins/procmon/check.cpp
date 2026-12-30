/*********************IMPORTANT DRAKVUF LICENSE TERMS***********************
 *                                                                         *
 * DRAKVUF (C) 2014-2024 Tamas K Lengyel.                                  *
 * Tamas K Lengyel is hereinafter referred to as the author.               *
 * This program is free software; you may redistribute and/or modify it    *
 * under the terms of the GNU General Public License as published by the   *
 * Free Software Foundation; Version 2 ("GPL"), BUT ONLY WITH ALL OF THE   *
 * CLARIFICATIONS AND EXCEPTIONS DESCRIBED HEREIN.  This guarantees your   *
 * right to use, modify, and redistribute this software under certain      *
 * conditions.  If you wish to embed DRAKVUF technology into proprietary   *
 * software, alternative licenses can be acquired from the author.         *
 *                                                                         *
 * Note that the GPL places important restrictions on "derivative works",  *
 * yet it does not provide a detailed definition of that term.  To avoid   *
 * misunderstandings, we interpret that term as broadly as copyright law   *
 * allows.  For example, we consider an application to constitute a        *
 * derivative work for the purpose of this license if it does any of the   *
 * following with any software or content covered by this license          *
 * ("Covered Software"):                                                   *
 *                                                                         *
 * o Integrates source code from Covered Software.                         *
 *                                                                         *
 * o Reads or includes copyrighted data files.                             *
 *                                                                         *
 * o Is designed specifically to execute Covered Software and parse the    *
 * results (as opposed to typical shell or execution-menu apps, which will *
 * execute anything you tell them to).                                     *
 *                                                                         *
 * o Includes Covered Software in a proprietary executable installer.  The *
 * installers produced by InstallShield are an example of this.  Including *
 * DRAKVUF with other software in compressed or archival form does not     *
 * trigger this provision, provided appropriate open source decompression  *
 * or de-archiving software is widely available for no charge.  For the    *
 * purposes of this license, an installer is considered to include Covered *
 * Software even if it actually retrieves a copy of Covered Software from  *
 * another source during runtime (such as by downloading it from the       *
 * Internet).                                                              *
 *                                                                         *
 * o Links (statically or dynamically) to a library which does any of the  *
 * above.                                                                  *
 *                                                                         *
 * o Executes a helper program, module, or script to do any of the above.  *
 *                                                                         *
 * This list is not exclusive, but is meant to clarify our interpretation  *
 * of derived works with some common examples.  Other people may interpret *
 * the plain GPL differently, so we consider this a special exception to   *
 * the GPL that we apply to Covered Software.  Works which meet any of     *
 * these conditions must conform to all of the terms of this license,      *
 * particularly including the GPL Section 3 requirements of providing      *
 * source code and allowing free redistribution of the work as a whole.    *
 *                                                                         *
 * Any redistribution of Covered Software, including any derived works,    *
 * must obey and carry forward all of the terms of this license, including *
 * obeying all GPL rules and restrictions.  For example, source code of    *
 * the whole work must be provided and free redistribution must be         *
 * allowed.  All GPL references to "this License", are to be treated as    *
 * including the terms and conditions of this license text as well.        *
 *                                                                         *
 * Because this license imposes special exceptions to the GPL, Covered     *
 * Work may not be combined (even as part of a larger work) with plain GPL *
 * software.  The terms, conditions, and exceptions of this license must   *
 * be included as well.  This license is incompatible with some other open *
 * source licenses as well.  In some cases we can relicense portions of    *
 * DRAKVUF or grant special permissions to use it in other open source     *
 * software.  Please contact tamas.k.lengyel@gmail.com with any such       *
 * requests.  Similarly, we don't incorporate incompatible open source     *
 * software into Covered Software without special permission from the      *
 * copyright holders.                                                      *
 *                                                                         *
 * If you have any questions about the licensing restrictions on using     *
 * DRAKVUF in other works, are happy to help.  As mentioned above,         *
 * alternative license can be requested from the author to integrate       *
 * DRAKVUF into proprietary applications and appliances.  Please email     *
 * tamas.k.lengyel@gmail.com for further information.                      *
 *                                                                         *
 * If you have received a written license agreement or contract for        *
 * Covered Software stating terms other than these, you may choose to use  *
 * and redistribute Covered Software under those terms instead of these.   *
 *                                                                         *
 * Source is provided to this software because we believe users have a     *
 * right to know exactly what a program is going to do before they run it. *
 * This also allows you to audit the software for security holes.          *
 *                                                                         *
 * Source code also allows you to port DRAKVUF to new platforms, fix bugs, *
 * and add new features.  You are highly encouraged to submit your changes *
 * on https://github.com/tklengyel/drakvuf, or by other methods.           *
 * By sending these changes, it is understood (unless you specify          *
 * otherwise) that you are offering unlimited, non-exclusive right to      *
 * reuse, modify, and relicense the code.  DRAKVUF will always be          *
 * available Open Source, but this is important because the inability to   *
 * relicense code has caused devastating problems for other Free Software  *
 * projects (such as KDE and NASM).                                        *
 * To specify special license conditions of your contributions, just say   *
 * so when you send them.                                                  *
 *                                                                         *
 * This program is distributed in the hope that it will be useful, but     *
 * WITHOUT ANY WARRANTY; without even the implied warranty of              *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the DRAKVUF   *
 * license file for more details (it's in a COPYING file included with     *
 * DRAKVUF, and also available from                                        *
 * https://github.com/tklengyel/drakvuf/COPYING)                           *
 *                                                                         *
 ***************************************************************************/

#include "image_parts.h"
#include <algorithm>
#include <cstring>
#include <map>
#include <vector>

#include "plugins/output_format.h"
#include "linux_utils.h"
#include "privileges.h"
#include "winnt.h"

// Last: its macro `fail` is a member's name in the C++ streams
#include <check.h>

START_TEST(test_protection_attributes_stringify)
{
    ck_assert(stringify_protection_attributes(PAGE_NOACCESS) == std::string("PAGE_NOACCESS"));
    ck_assert(stringify_protection_attributes(PAGE_EXECUTE_READWRITE) == std::string("PAGE_EXECUTE_READWRITE"));
    ck_assert(stringify_protection_attributes(PAGE_GUARD | PAGE_NOCACHE) == std::string("PAGE_GUARD;PAGE_NOCACHE"));
}
END_TEST

START_TEST(test_environment_variable_name)
{
    ck_assert(environment_variable_name("PATH=/usr/local/bin:/usr/bin:/bin") == "PATH");
    ck_assert(environment_variable_name("empty=") == "empty");
    ck_assert(environment_variable_name("twice=a=b") == "twice");
    ck_assert(environment_variable_name("=C:=x") == "");
    ck_assert(environment_variable_name("not variable") == "");
    ck_assert(environment_variable_name("") == "");
    ck_assert(environment_variable_name(nullptr) == "");
}
END_TEST

START_TEST(test_privileges)
{
    // Readable memory without end, with this number in front of the list
    uint32_t in_front = 2;
    size_t largest = 0;
    auto read = [&](size_t offset, void* to, size_t size)
    {
        largest = std::max(largest, size);
        memset(to, 0, size);
        if (!offset)
            memcpy(to, &in_front, sizeof(in_front));
        return true;
    };

    uint32_t count = 0;
    std::vector<LUID_AND_ATTRIBUTES> privileges;
    ck_assert(read_privileges(read, &count, &privileges));
    ck_assert(count == 2 && privileges.size() == 2);

    // 4 billion of 12 bytes each
    in_front = 0xffffffff;
    ck_assert(read_privileges(read, &count, &privileges));
    ck_assert(count == 0xffffffff && privileges.size() == MAX_PRIVILEGES);
    ck_assert(largest <= MAX_PRIVILEGES * sizeof(LUID_AND_ATTRIBUTES));

    in_front = 0;
    ck_assert(!read_privileges(read, &count, &privileges));
    ck_assert(!read_privileges([](size_t, void*, size_t)
    {
        return false;
    }, &count, &privileges));
}
END_TEST

START_TEST(test_parts_of_an_image)
{
    // The header, .text, .data and .rsrc: 1, 4, 3 and 2 pages
    constexpr uint64_t VAD = 0x1000, AREA = 0x2000, PARTS = AREA + 0x80;
    constexpr uint32_t READONLY = 1, EXECUTE_READ = 3, WRITECOPY = 5, EXECUTE_WRITECOPY = 7;
    const image_parts where{ 0x48, 0x80, 0, 0x10, 0x20, 0x2c, 1 };
    std::map<uint64_t, uint64_t> words;
    const auto part = [&](size_t n, uint32_t pages, uint32_t protection, bool last = false)
    {
        const uint64_t at = PARTS + n * 0x38;
        words[at] = AREA, words[at + 0x10] = last ? 0 : at + 0x38;
        // Accessed, and a part of StartingSector, are beside it
        words[at + 0x20] = 1 | protection << 1 | 0x5 << 6, words[at + 0x2c] = pages;
    };
    const auto read = [&](uint64_t from, void* to, size_t size)
    {
        const auto it = words.find(from);
        return it != words.end() && memcpy(to, &it->second, size);
    };
    words[VAD + 0x48] = PARTS + 0x38;
    part(0, 1, READONLY), part(1, 4, EXECUTE_READ), part(2, 3, WRITECOPY), part(3, 2, READONLY, true);

    ck_assert(where.has_data(VAD, 10, 1, 1, read) == false);
    ck_assert(where.has_data(VAD, 10, 4, 4, read) == false);
    ck_assert(where.has_data(VAD, 10, 5, 5, read) == true);
    ck_assert(where.has_data(VAD, 10, 4, 5, read) == true);
    ck_assert(where.has_data(VAD, 10, 7, 7, read) == true);
    ck_assert(where.has_data(VAD, 10, 9, 9, read) == true);
    ck_assert(where.has_data(VAD, 10, 0, 0, read) == true);
    ck_assert(where.has_data(VAD, 10, 0, 9, read) == true);
    // A section that is for both by the file is code: programs that unpack themselves have one
    part(2, 3, EXECUTE_WRITECOPY);
    ck_assert(where.has_data(VAD, 10, 1, 7, read) == false);

    // Not an image of this size, not all there, somebody else's, without an end, of one part
    ck_assert(!where.has_data(VAD, 11, 5, 5, read));
    words.erase(PARTS + 2 * 0x38 + 0x2c);
    ck_assert(!where.has_data(VAD, 10, 5, 5, read));
    part(2, 3, WRITECOPY);
    words[PARTS + 2 * 0x38] = AREA + 8;
    ck_assert(!where.has_data(VAD, 10, 5, 5, read));
    part(2, 3, WRITECOPY), words[PARTS + 3 * 0x38 + 0x10] = PARTS;
    ck_assert(!where.has_data(VAD, 10, 5, 5, read));
    part(0, 10, EXECUTE_WRITECOPY, true);
    ck_assert(!where.has_data(VAD, 10, 5, 5, read));
    words[VAD + 0x48] = 0;
    ck_assert(!where.has_data(VAD, 10, 5, 5, read));
}
END_TEST

START_TEST(test_exec_strings)
{
    // As the kernel lays them out: the arguments, then the variables
    const std::vector<std::string> given{ "sh", "-c", "id; ls", "", "PATH=/bin", "LD_PRELOAD=a.so", "HOME=/", "LD_PRELOAD=b.so" };
    std::map<uint64_t, std::string> stack;
    uint64_t top = 0x7ffd0000;
    for (const auto& s : given)
    {
        stack[top] = s;
        top += s.size() + 1;
    }
    auto read = [&](uint64_t addr, std::string* text)
    {
        auto found = stack.find(addr);
        if (found == stack.end())
            return false;
        *text = found->second;
        return true;
    };

    auto strings = read_exec_strings(0x7ffd0000, 4, 4, { "LD_PRELOAD" }, read);
    ck_assert(strings.command_line == "sh -c id; ls ");
    ck_assert(strings.environment == std::vector<std::string>({ "LD_PRELOAD=a.so", "LD_PRELOAD=b.so" }));
    ck_assert(!strings.cut);

    // More than are there, as after a stack that could not be read
    strings = read_exec_strings(0x7ffd0000, 3, 100, { "HOME" }, read);
    ck_assert(strings.command_line == "sh -c id; ls");
    ck_assert(strings.environment.size() == 1 && !strings.cut);
}
END_TEST

START_TEST(test_exec_strings_without_end)
{
    // One page mapped over the whole address space, and counts that a kernel module wrote
    size_t reads = 0, length = 0;
    auto read = [&](uint64_t, std::string* text)
    {
        reads++;
        text->assign(length, 'A');
        return true;
    };

    length = 128 * 1024;
    auto strings = read_exec_strings(0x7ffd0000, 0xffffffff, 0xffffffff, {}, read);
    ck_assert(strings.cut);
    ck_assert(strings.command_line.size() <= MAX_EXEC_BYTES + length);

    length = 0;
    reads = 0;
    strings = read_exec_strings(0x7ffd0000, 0, 0xffffffff, { "" }, read);
    ck_assert(strings.cut);
    ck_assert(reads <= MAX_EXEC_BYTES / 9 + 1);
}
END_TEST

Suite* protection_attributes_suite(void)
{
    Suite* s;
    TCase* tc_core;

    s = suite_create("Stringify protection attributes");

    /* Core test case */
    tc_core = tcase_create("Core");

    tcase_add_test(tc_core, test_protection_attributes_stringify);
    tcase_add_test(tc_core, test_privileges);
    suite_add_tcase(s, tc_core);

    return s;
}

Suite* environment_variables_suite(void)
{
    Suite* s;
    TCase* tc_core;

    s = suite_create("Parse environment variables");

    /* Core test case */
    tc_core = tcase_create("Core");

    tcase_add_test(tc_core, test_environment_variable_name);
    tcase_add_test(tc_core, test_parts_of_an_image);
    tcase_add_test(tc_core, test_exec_strings);
    tcase_add_test(tc_core, test_exec_strings_without_end);
    suite_add_tcase(s, tc_core);

    return s;
}

int main(void)
{
    int number_failed;
    Suite* s;
    SRunner* sr;

    s = protection_attributes_suite();
    sr = srunner_create(s);
    srunner_add_suite(sr, environment_variables_suite());

    srunner_run_all(sr, CK_NORMAL);
    number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}