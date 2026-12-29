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

#include <optional>
#include <sstream>
#include <string>

#include <check.h>

#include <algorithm>
#include <map>
#include <vector>

#include "../../libdrakvuf/libdrakvuf.h"
#include "private.h"
#include "origin.h"
#include "linux.h"
#include "linux_call.h"
#include "in_progress.h"
#include "traced_calls.h"
#include "plugins/helpers/linux_compat_syscall.h"
#include "plugins/helpers/counted_string.h"

START_TEST(test_syscall_arg_type_parameters)
{
    for (size_t i = 0; i < syscalls_ns::arg_type_t::__ARG_TYPE_MAX; i++)
        ck_assert_msg(syscalls_ns::arg_types.find((syscalls_ns::arg_type_t)i) != syscalls_ns::arg_types.end(), "information missing for syscall argument type %zu", i);
}
END_TEST

Suite* syscall_parameters_suite(void)
{
    Suite* s;
    TCase* tc_core;

    s = suite_create("Check known syscall argument parameters");

    /* Core test case */
    tc_core = tcase_create("Core");

    tcase_add_test(tc_core, test_syscall_arg_type_parameters);
    suite_add_tcase(s, tc_core);

    return s;
}

/* --- syscalls_origin: made-up code --------------------------------------------------------- */

using syscalls_origin::address;
using bytes = std::vector<uint8_t>;

// Regions of bytes; a read stops where its region ends, as vmi_read stops at a page not present
struct memory
{
    std::map<address, bytes> regions;

    void put(address at, bytes code)
    {
        regions[at] = std::move(code);
    }

    syscalls_origin::reader reader() const
    {
        return [this](address at, void* buffer, size_t size) -> size_t
        {
            auto it = regions.upper_bound(at);
            if (it == regions.begin())
                return 0;
            --it;
            if (at >= it->first + it->second.size())
                return 0;
            const size_t n = std::min<size_t>(size, it->first + it->second.size() - at);
            memcpy(buffer, it->second.data() + (at - it->first), n);
            return n;
        };
    }
};

static bytes le(uint64_t value, size_t width)
{
    bytes out;
    for (size_t i = 0; i < width; i++)
        out.push_back(static_cast<uint8_t>(value >> (8 * i)));
    return out;
}

static bytes cat(std::initializer_list<bytes> parts)
{
    bytes out;
    for (const auto& part : parts)
        out.insert(out.end(), part.begin(), part.end());
    return out;
}

// A rel32 or disp32 from the end of the instruction at `end` to `to`
static bytes rel(address end, address to)
{
    return le(static_cast<uint32_t>(static_cast<int32_t>(to - end)), 4);
}

static constexpr address STUB = 0x7ff812341000;          // ntdll!NtAllocateVirtualMemory
static constexpr address FRAME0 = STUB + syscalls_origin::STUB64_CALLER;
static constexpr address APP = 0x7ff812000000;           // the sample's image

static const bytes NTDLL_STUB =
{
    0x4c, 0x8b, 0xd1, 0xb8, 0x18, 0x00, 0x00, 0x00, 0xf6, 0x04, 0x25, 0x08, 0x03, 0xfe, 0x7f, 0x01,
    0x75, 0x03, 0x0f, 0x05, 0xc3, 0xcd, 0x2e, 0xc3, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
};

// The sample's code calling `to` at `at` with e8 rel32; the return address
static address call_rel32(memory& m, address at, address to)
{
    m.put(at, cat({ { 0x90 }, { 0xe8 }, rel(at + 6, to) }));
    return at + 6;
}

START_TEST(test_origin_stub64)
{
    memory m;
    m.put(STUB, NTDLL_STUB);
    // After its `syscall`, and after its int 2Eh
    const address callers[] = { FRAME0, STUB + syscalls_origin::STUB64_INT_CALLER };
    for (address frame0 : callers)
    {
        const auto stub = syscalls_origin::find_stub64(m.reader(), frame0);
        ck_assert(stub && stub->service == 0x18u && stub->start == STUB);
    }
    // Not the instruction after either
    ck_assert(!syscalls_origin::find_stub64(m.reader(), STUB + 0x10));
    ck_assert(!syscalls_origin::find_stub64(m.reader(), STUB + 0x18));
    // An int 2Eh of the program's own
    bytes own(0x40, 0x90);
    own[0x20] = 0xcd;
    own[0x21] = 0x2e;
    m.put(APP, own);
    ck_assert(!syscalls_origin::find_stub64(m.reader(), APP + 0x22));
    // A stub a hook was put in
    bytes hooked = NTDLL_STUB;
    hooked[0] = 0xe9;
    m.put(STUB, hooked);
    ck_assert(!syscalls_origin::find_stub64(m.reader(), FRAME0));
    ck_assert(!syscalls_origin::find_stub64(m.reader(), STUB + syscalls_origin::STUB64_INT_CALLER));
    // Code that is not there
    ck_assert(!syscalls_origin::find_stub64(m.reader(), 0x10));
}
END_TEST

START_TEST(test_origin_calls_that_reach_the_stub)
{
    memory m;
    m.put(STUB, NTDLL_STUB);
    const auto read = m.reader();

    // call rel32 straight to the stub, as ntdll's own code calls it
    address ret = call_rel32(m, APP, STUB);
    ck_assert_uint_eq(syscalls_origin::call_target(read, ret, false, STUB), STUB);
    ck_assert_uint_eq(syscalls_origin::indirect_call(read, ret, STUB, syscalls_origin::STUB64_SIZE, false), 0);

    // call [rip+disp32] through the import address table, as kernelbase calls it
    const address iat = APP + 0x3000;
    m.put(iat, le(STUB, 8));
    m.put(APP + 0x100, cat({ { 0xff, 0x15 }, rel(APP + 0x106, iat) }));
    ret = APP + 0x106;
    ck_assert_uint_eq(syscalls_origin::call_target(read, ret, false, STUB), STUB);
    ck_assert_uint_eq(syscalls_origin::indirect_call(read, ret, STUB, syscalls_origin::STUB64_SIZE, false), 0);

    // call rel32 to an import thunk, jmp [rip+disp32]: code built without dllimport
    const address thunk = APP + 0x200;
    m.put(thunk, cat({ { 0xff, 0x25 }, rel(thunk + 6, iat) }));
    ret = call_rel32(m, APP + 0x300, thunk);
    ck_assert_uint_eq(syscalls_origin::indirect_call(read, ret, STUB, syscalls_origin::STUB64_SIZE, false), 0);

    // The same thunk with a REX prefix, behind an incremental link's jmp rel32
    const address rex_thunk = APP + 0x400;
    m.put(rex_thunk, cat({ { 0x48, 0xff, 0x25 }, rel(rex_thunk + 7, iat) }));
    const address ilt = APP + 0x500;
    m.put(ilt, cat({ { 0xe9 }, rel(ilt + 5, rex_thunk) }));
    ret = call_rel32(m, APP + 0x600, ilt);
    ck_assert_uint_eq(syscalls_origin::call_target(read, ret, false, STUB), STUB);

    // call rax: nothing decodes
    m.put(APP + 0x700, { 0x90, 0x90, 0x90, 0x90, 0xff, 0xd0 });
    ck_assert_uint_eq(syscalls_origin::call_target(read, APP + 0x706, false, STUB), 0);
}
END_TEST

START_TEST(test_origin_indirect_syscalls)
{
    memory m;
    m.put(STUB, NTDLL_STUB);
    const auto read = m.reader();

    // A call straight to ntdll's `syscall`, past the stub's start
    address ret = call_rel32(m, APP, STUB + 0x12);
    ck_assert_uint_eq(syscalls_origin::indirect_call(read, ret, STUB, syscalls_origin::STUB64_SIZE, false), STUB + 0x12);

    // HellsHall: mov r10, rcx; mov eax, [rip+x]; jmp [rip+y] to ntdll's `syscall`
    const address hellshall = APP + 0x1000;
    m.put(hellshall, { 0x4c, 0x8b, 0xd1, 0x8b, 0x05, 0x10, 0x20, 0x00, 0x00, 0xff, 0x25, 0x0a, 0x20, 0x00, 0x00, 0xc3 });
    ret = call_rel32(m, APP + 0x100, hellshall);
    ck_assert_uint_eq(syscalls_origin::indirect_call(read, ret, STUB, syscalls_origin::STUB64_SIZE, false), hellshall);

    // SysWhispers3's jumper: registers saved, two calls, then mov r10, rcx; jmp r11 at 0x47
    const address jumper = APP + 0x2000;
    m.put(jumper,
    {
        0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x89, 0x54, 0x24, 0x10, 0x4c, 0x89, 0x44, 0x24, 0x18,
        0x4c, 0x89, 0x4c, 0x24, 0x20, 0x48, 0x83, 0xec, 0x28, 0xb9, 0x1e, 0x0d, 0x0f, 0xc0, 0xe8,
        0x00, 0x01, 0x00, 0x00, 0x49, 0x89, 0xc3, 0xb9, 0x1e, 0x0d, 0x0f, 0xc0, 0xe8, 0x00, 0x02,
        0x00, 0x00, 0x48, 0x83, 0xc4, 0x28, 0x48, 0x8b, 0x4c, 0x24, 0x08, 0x48, 0x8b, 0x54, 0x24,
        0x10, 0x4c, 0x8b, 0x44, 0x24, 0x18, 0x4c, 0x8b, 0x4c, 0x24, 0x20, 0x4c, 0x8b, 0xd1, 0x41,
        0xff, 0xe3,
    });
    ck_assert(syscalls_origin::looks_like_syscall_stub(read, jumper));
    ret = call_rel32(m, APP + 0x200, jumper);
    ck_assert_uint_eq(syscalls_origin::indirect_call(read, ret, STUB, syscalls_origin::STUB64_SIZE, false), jumper);

    // A wrapper that tail-calls the export: sub rsp; call log; add rsp; jmp NtAllocateVirtualMemory
    const address wrapper = APP + 0x3000;
    m.put(wrapper, cat({ { 0x48, 0x83, 0xec, 0x28, 0xe8 }, le(0x100, 4), { 0x48, 0x83, 0xc4, 0x28, 0xe9 }, le(0x200, 4) }));
    ck_assert(!syscalls_origin::looks_like_syscall_stub(read, wrapper));
    ret = call_rel32(m, APP + 0x300, wrapper);
    ck_assert_uint_eq(syscalls_origin::indirect_call(read, ret, STUB, syscalls_origin::STUB64_SIZE, false), 0);

    // ntdll's stub is no stub of the sample's
    ck_assert(!syscalls_origin::looks_like_syscall_stub(read, STUB));
}
END_TEST

START_TEST(test_origin_wow64)
{
    memory m;
    const auto read = m.reader();
    // 32-bit ntdll!NtClose: mov eax, 3000Fh; mov edx, Wow64SystemServiceCall; call edx; ret 4
    const address stub = 0x77d42b30;
    m.put(stub, { 0xb8, 0x0f, 0x00, 0x03, 0x00, 0xba, 0xb0, 0xa8, 0xd5, 0x77, 0xff, 0xd2, 0xc2, 0x04, 0x00 });
    ck_assert(syscalls_origin::is_stub32(read, stub + syscalls_origin::STUB32_CALLER));
    ck_assert(!syscalls_origin::is_stub32(read, stub + 5));

    // call [__imp__NtClose@4], an absolute address in 32-bit code
    m.put(0x00402000, le(stub, 4));
    m.put(0x00401000, { 0xff, 0x15, 0x00, 0x20, 0x40, 0x00 });
    ck_assert_uint_eq(syscalls_origin::call_target(read, 0x00401006, true, stub), stub);
    ck_assert_uint_eq(syscalls_origin::indirect_call(read, 0x00401006, stub, syscalls_origin::STUB32_CALLER, true), 0);

    // A call to the stub's mov edx, past its start
    const address ret = call_rel32(m, 0x00401100, stub + 5);
    ck_assert_uint_eq(syscalls_origin::indirect_call(read, ret, stub, syscalls_origin::STUB32_CALLER, true), stub + 5);
}
END_TEST

START_TEST(test_origin_other_service)
{
    using syscalls_origin::other_service;
    using syscalls_origin::service_of;

    ck_assert_uint_eq(service_of(0x18, true), 0x18);
    ck_assert_uint_eq(service_of(738, false), 0x12e2);

    // win32u!NtGdiInit's stub and the win32k service dispatched: the table's bit counts
    ck_assert(!other_service(0x12e2, { service_of(738, false) }));
    ck_assert(other_service(0x12e2, { service_of(738, true) }));
    // Another service's stub ran the syscall
    ck_assert(other_service(0x18, { service_of(0x19, true) }));
    // A routine the linker folded: any of its entries is the stub's
    ck_assert(!other_service(0x19, { service_of(0x18, true), service_of(0x19, true) }));
    ck_assert(other_service(0x1a, { service_of(0x18, true), service_of(0x19, true) }));
    // The bits of eax above the table's are not the service
    ck_assert(!other_service(0x30018, { service_of(0x18, true) }));
    // Nothing known of what is dispatched
    ck_assert(!other_service(0x18, {}));
}
END_TEST

// What a program hides behind a NUL in a counted string
START_TEST(test_counted_text)
{
    const auto text = [](std::string contents)
    {
        unicode_string_t us{};
        us.contents = reinterpret_cast<uint8_t*>(contents.data());
        us.length = contents.size();
        return counted_text(&us);
    };
    ck_assert(text("Updater") == "Updater");
    ck_assert(text(std::string("Updater\0x", 9)) == "Updater\\x00x");
    ck_assert(text(std::string("\0\0Run\0", 6)) == "\\x00\\x00Run\\x00");
    ck_assert(text("").empty());
    ck_assert(counted_text(nullptr).empty());
}
END_TEST

// A frame's module in a JSON record: "" for memory no file backs, null when not looked up
START_TEST(test_origin_module_printed)
{
    auto printed = [](const std::optional<fmt::Estr<std::string>>& module)
    {
        std::stringstream ss;
        ck_assert(jsonfmt::print_data(ss, module, ','));
        return ss.str();
    };
    ck_assert(printed(syscalls_ns::exact_str("")) == "\"\"");
    ck_assert(printed(syscalls_ns::exact_str("\\Windows\\System32\\ntdll.dll")) == "\"\\\\Windows\\\\System32\\\\ntdll.dll\"");
    ck_assert(printed({}) == "null");
    // What fmt::Estr prints by itself, and other plugins keep
    ck_assert(printed(fmt::Estr(std::string())) == "\"(null)\"");
}
END_TEST

// The i386 syscalls filetracer, fileextractor and memdump handle as x86-64
// ones: the numbers and names are this plugin's tables', so a record of
// theirs joins the syscall's by its name.
START_TEST(test_linux_compat_translations)
{
    using namespace syscalls_ns;

    // i386 syscalls with another name than the x86-64 one doing the same
    const std::map<std::string, std::string> renamed =
    {
        { "oldstat", "stat" }, { "oldlstat", "lstat" }, { "oldfstat", "fstat" },
        { "stat64", "stat" }, { "lstat64", "lstat" }, { "fstat64", "fstat" },
        { "_llseek", "lseek" }, { "mmap2", "mmap" }, { "sendfile", "sendfile64" },
        { "truncate64", "truncate" }, { "ftruncate64", "ftruncate" },
        { "chown32", "chown" }, { "fchown32", "fchown" }, { "lchown32", "lchown" },
    };

    ck_assert(NUM_SYSCALLS_LINUX_X32 > 0);
    for (const auto& t : linux_compat::translations)
    {
        ck_assert_msg(t.i386 < NUM_SYSCALLS_LINUX_IA32 && linuxsc::linux_syscalls_table_ia32[t.i386],
            "i386 syscall %u is not in the table", t.i386);
        const char* ia32_name = linuxsc::linux_syscalls_table_ia32[t.i386]->display_name;
        ck_assert_msg(!strcmp(ia32_name, t.name), "i386 syscall %u is %s, not %s", t.i386, ia32_name, t.name);

        auto it = renamed.find(t.name);
        const std::string expected = it == renamed.end() ? t.name : it->second;
        const char* x64_name = linuxsc::x64_definition(t.x64)->display_name;
        ck_assert_msg(expected == x64_name, "x86-64 syscall %u is %s, not %s", t.x64, x64_name, expected.c_str());
    }

    ck_assert(linux_compat::find(5)->x64 == 2);     // open
    ck_assert(!linux_compat::find(90));             // mmap: one pointer to its arguments
    ck_assert(!linux_compat::find(102));            // socketcall
    ck_assert(!linux_compat::find(0x1000));
}
END_TEST

START_TEST(test_linux_compat_arguments)
{
    // lseek(fd, -1, SEEK_END): a 32-bit off_t
    uint64_t lseek[6] = { 3, 0xffffffff, 2 };
    linux_compat::to_x64_args(linux_compat::NR_lseek, lseek);
    ck_assert(static_cast<int64_t>(lseek[1]) == -1 && lseek[2] == 2);

    // _llseek(fd, high, low, result, whence)
    uint64_t llseek[6] = { 3, 0x1, 0x80000000, 0xff9e4000, 1 };
    linux_compat::to_x64_args(linux_compat::NR_llseek, llseek);
    ck_assert(llseek[1] == 0x180000000 && llseek[2] == 1);

    // pwrite64(fd, buf, count, pos_low, pos_high)
    uint64_t pwrite[6] = { 3, 0x8048000, 0x10, 0xfffff000, 0x2 };
    linux_compat::to_x64_args(linux_compat::NR_pwrite64, pwrite);
    ck_assert(pwrite[3] == 0x2fffff000 && pwrite[2] == 0x10);

    // mmap2's offset is in pages; ftruncate64's length in two halves
    uint64_t mmap2[6] = { 0, 0x2000, 7, 0x22, 0xffffffff, 0x100000 };
    linux_compat::to_x64_args(linux_compat::NR_mmap2, mmap2);
    ck_assert(mmap2[5] == 0x100000000 && mmap2[2] == 7 && static_cast<int>(mmap2[4]) == -1);
    uint64_t ftruncate[6] = { 3, 0x0, 0x1 };
    linux_compat::to_x64_args(linux_compat::NR_ftruncate64, ftruncate);
    ck_assert(ftruncate[1] == 0x100000000);

    // clone's tls and child_tid change places; open is as it is
    uint64_t clone[6] = { 0x100, 0, 0x11, 0x22, 0x33 };
    linux_compat::to_x64_args(linux_compat::NR_clone, clone);
    ck_assert(clone[0] == 0x100 && clone[3] == 0x33 && clone[4] == 0x22);
    uint64_t open[6] = { 0x8048000, 0x10800, 0 };
    linux_compat::to_x64_args(5, open);
    ck_assert(open[0] == 0x8048000 && open[1] == 0x10800);
}
END_TEST

// Whatever number a program asks for has a name: what is left out is where it can hide
START_TEST(test_linux_every_number_has_a_call)
{
    using namespace syscalls_ns;
    const auto name = [](uint64_t nr, bool ia32 = false)
    {
        return std::string(find_linux_call(nr, ia32).name());
    };

    ck_assert(name(0) == "read" && name(332) == "statx" && name(334) == "rseq");
    ck_assert(name(425) == "io_uring_setup" && name(435) == "clone3" && name(438) == "pidfd_getfd" && name(452) == "fchmodat2");
    ck_assert(name(425, true) == "io_uring_setup" && name(5, true) == "open");

    // In no table: between two, past the end of both, -1, more than a kernel takes
    const uint64_t in_no_table[] = { 335, 423, 5000, 0xffffffff, 0x100000001 };
    for (uint64_t nr : in_no_table)
    {
        const auto call = find_linux_call(nr, false);
        ck_assert(call.name() == "syscall_" + std::to_string(nr));
        ck_assert(call.num == nr && call.sc->num_args == 6 && !call.x32 && !strcmp(call.type, SYSCALL_TYPE_LINUX_X64));
    }
    ck_assert(name(387, true) == "syscall_387" && name(100000, true) == "syscall_100000");
}
END_TEST

START_TEST(test_linux_x32_numbers)
{
    using namespace syscalls_ns;
    constexpr uint64_t bit = linux_x32::SYSCALL_BIT;

    // The numbers of the ABI's own, first and last and the two that are out of order, and a common one
    const std::map<uint64_t, std::string> calls =
    {
        { 512, "rt_sigaction" }, { 520, "execve" }, { 521, "ptrace" }, { 540, "process_vm_writev" }, { 541, "setsockopt" },
        { 543, "io_setup" }, { 545, "execveat" }, { 547, "pwritev2" }, { 1, "write" }, { 257, "openat" }, { 426, "io_uring_enter" },
    };
    for (const auto& [nr, expected] : calls)
    {
        const auto call = find_linux_call(bit | nr, false);
        ck_assert_msg(call.name() == expected, "x32 syscall %lu is %s, not %s", (unsigned long)nr, call.name(), expected.c_str());
        ck_assert(call.x32 && call.num == (bit | nr) && !strcmp(call.type, SYSCALL_TYPE_LINUX_X64));
    }
    ck_assert(std::string(find_linux_call(bit | 548, false).name()) == "syscall_" + std::to_string(bit | 548));

    // The bit alone does not make one, and a 32-bit call has none
    ck_assert(!find_linux_call(0xffffffff, false).x32 && !find_linux_call(bit << 1 | bit, false).x32);
    ck_assert(!find_linux_call(520, false).x32 && !find_linux_call(bit | 5, true).x32);
}
END_TEST

// A call that its tracer makes another before the kernel makes it
START_TEST(test_linux_traced_calls)
{
    using namespace syscalls_ns;
    constexpr uint64_t undone = -38;    // -ENOSYS
    const call_registers getpid{ 39, undone, {} };
    const call_registers openat{ 257, undone, { 0xffffff9c, 0x5000 } };
    const call_registers other_path{ 257, undone, { 0xffffff9c, 0x6000 } };

    traced_calls calls;
    ck_assert(calls.enter(101, { .registers = getpid }));
    ck_assert(!calls.written(101, getpid));                     // written as it was
    ck_assert(!calls.written(102, openat));                     // a thread in no call
    calls.about_to_write(101, getpid);
    ck_assert(calls.written(101, openat)->number == 39);
    ck_assert(calls.written(101, other_path)->args[1] == 0x5000);
    ck_assert(!calls.written(101, other_path));

    // A result of its own, written first, does not make it a call that was made
    call_registers with_result = other_path;
    with_result.result = 0;
    calls.about_to_write(101, other_path);
    ck_assert(!calls.written(101, with_result));
    calls.about_to_write(101, with_result);
    ck_assert(calls.written(101, getpid)->number == 257);

    // The kernel's does: what is written then is no call
    call_registers made = getpid;
    made.result = 4711;
    calls.about_to_write(101, made);
    ck_assert(!calls.written(101, openat) && !calls.find(101));

    // The upper half of the number is not the kernel's to look at
    ck_assert(getpid.same_call({ 0x700000000 | 39, 0, {} }));

    ck_assert(sets_registers(6) && sets_registers(13) && sets_registers(0x4205) && sets_registers(0x4212));
    // PTRACE_POKEDATA, PTRACE_GETREGS, PTRACE_SYSCALL, PTRACE_GETREGSET
    ck_assert(!sets_registers(5) && !sets_registers(12) && !sets_registers(24) && !sets_registers(0x4204));

    // As many as are kept, and one more: said, and started over
    traced_calls many;
    for (uint32_t tid = 0; tid < traced_calls::MAX; tid++)
        ck_assert(many.enter(tid, { .registers = getpid }));
    ck_assert(many.enter(7, { .registers = openat }));
    ck_assert(!many.enter(traced_calls::MAX, { .registers = getpid }));
    ck_assert(!many.find(7) && many.find(traced_calls::MAX));
}
END_TEST

Suite* linux_compat_suite(void)
{
    Suite* s = suite_create("32-bit Linux syscalls as x86-64 ones");
    TCase* tc = tcase_create("Core");
    tcase_add_test(tc, test_linux_compat_translations);
    tcase_add_test(tc, test_linux_compat_arguments);
    tcase_add_test(tc, test_linux_every_number_has_a_call);
    tcase_add_test(tc, test_linux_x32_numbers);
    tcase_add_test(tc, test_linux_traced_calls);
    suite_add_tcase(s, tc);
    return s;
}

Suite* syscall_origin_suite(void)
{
    Suite* s = suite_create("Where a Windows syscall was made from");
    TCase* tc = tcase_create("Core");
    tcase_add_test(tc, test_origin_stub64);
    tcase_add_test(tc, test_origin_calls_that_reach_the_stub);
    tcase_add_test(tc, test_origin_indirect_syscalls);
    tcase_add_test(tc, test_origin_wow64);
    tcase_add_test(tc, test_origin_other_service);
    tcase_add_test(tc, test_origin_module_printed);
    tcase_add_test(tc, test_counted_text);
    suite_add_tcase(s, tc);
    return s;
}

START_TEST(test_module_cache)
{
    syscalls_ns::module_cache cache;
    cache.add(4, { "\\SystemRoot\\system32\\ntoskrnl.exe", 0x1000, 0x1000 });
    cache.add(8, { "\\Windows\\System32\\ntdll.dll", 0x1000, 0x2000, 0x1000 });
    ck_assert(cache.find(8, 0x2fff)->name == "\\Windows\\System32\\ntdll.dll");
    ck_assert(cache.find(8, 0x2fff)->copy == 0x1000);
    ck_assert(!cache.find(8, 0x3000));
    ck_assert(!cache.find(12, 0x1000));
    cache.forget(8);
    ck_assert(!cache.find(8, 0x1000));
    ck_assert(cache.find(4, 0x1000));
    cache.forget(4);
    ck_assert(cache.held() == 0);
}
END_TEST

START_TEST(test_module_cache_has_a_limit)
{
    // One file with a long path, mapped again and again by many processes
    syscalls_ns::module_cache cache;
    const std::string path(60000, 'n');
    size_t most = 0;
    for (vmi_pid_t pid = 100; pid < 110; pid++)
        for (addr_t i = 0; i < 200; i++)
        {
            cache.add(pid, { path, i << 16, 0x1000 });
            ck_assert(cache.find(pid, i << 16));
            most = std::max(most, cache.held());
        }
    ck_assert(most <= syscalls_ns::module_cache::MAX_BYTES);

    // The kernel's modules are looked for when all have been added: none of them may be missing then
    for (addr_t i = 0; i < 300; i++)
        cache.add(4, { "\\SystemRoot\\system32\\drivers\\" + std::to_string(i), i << 16, 0x1000 });
    for (addr_t i = 0; i < 300; i++)
        ck_assert(cache.find(4, i << 16));

    // And with a short one
    cache = {};
    for (addr_t i = 0; i < 100000; i++)
        cache.add(100, { "a", i << 16, 0x1000 });
    ck_assert(cache.held() <= syscalls_ns::module_cache::MAX_PER_PROCESS * (sizeof(syscalls_ns::syscalls_module) + 1));
}
END_TEST

START_TEST(test_module_cache_forgets_what_is_unmapped)
{
    syscalls_ns::module_cache cache;
    cache.add(100, { "a", 0x10000, 0x5000 });
    cache.add(100, { "b", 0x20000, 0x1000 });
    cache.add(200, { "a", 0x10000, 0x5000 });
    const size_t one = cache.held() / 3;

    cache.forget_at(100, 0x15000);      // the first address past it
    ck_assert(cache.held() == 3 * one);
    cache.forget_at(100, 0x12345);
    ck_assert(!cache.find(100, 0x10000) && cache.find(100, 0x20000) && cache.find(200, 0x10000));
    ck_assert(cache.held() == 2 * one);
    cache.forget_at({}, 0x10000);
    ck_assert(!cache.find(200, 0x10000) && cache.held() == one);
}
END_TEST

START_TEST(test_unmaps_in_progress)
{
    using namespace syscalls_ns;
    unmaps_in_progress unmaps;
    ck_assert(unmaps.may_keep(unmaps.begun(), { 100, 0x10000, 0x15000 }));

    // One thread unmaps, another looks up what is there
    const auto before = unmaps.begun();
    unmaps.begin(1, { 100, 0x12000, 0x12001 });
    ck_assert(!unmaps.may_keep(before, { 100, 0x90000, 0x91000 }));     // begun during the lookup
    ck_assert(!unmaps.may_keep(unmaps.begun(), { 100, 0x10000, 0x15000 }));
    ck_assert(unmaps.may_keep(unmaps.begun(), { 200, 0x10000, 0x15000 }));
    ck_assert(unmaps.may_keep(unmaps.begun(), { 100, 0x12001, 0x15000 }));
    ck_assert(unmaps.may_keep(unmaps.begun(), { 100, 0x10000, 0x12000 }));

    ck_assert(unmaps.end(2).empty());
    ck_assert(unmaps.end(1).size() == 1);
    ck_assert(unmaps.may_keep(unmaps.begun(), { 100, 0x10000, 0x15000 }));
    ck_assert(!unmaps.may_keep(before, { 100, 0x10000, 0x15000 }));

    // With more threads than are kept nothing is remembered: that hides nothing
    for (uint32_t tid = 0; tid < unmaps_in_progress::MAX; tid++)
        unmaps.begin(tid, { 1, 0, 1 });
    ck_assert(unmaps.may_keep(unmaps.begun(), { 100, 0x10000, 0x15000 }));
    unmaps.begin(unmaps_in_progress::MAX, { 1, 0, 1 });
    ck_assert(!unmaps.may_keep(unmaps.begun(), { 100, 0x10000, 0x15000 }));
}
END_TEST

START_TEST(test_linux_unmapping_calls)
{
    using namespace syscalls_ns;
    using range = std::pair<addr_t, addr_t>;
    const range everything{ 0, ~0ULL };
    const auto of = [](uint64_t nr, bool ia32, std::vector<uint64_t> args)
    {
        return unmapped_by(find_linux_call(nr, ia32).sc, args);
    };

    ck_assert(of(11, false, { 0x1000, 0x2000 }) == range(0x1000, 0x3000));
    ck_assert(of(11, false, { 0x1000, ~0ULL }) == range(0x1000, ~0ULL));
    ck_assert(of(91, true, { 0x1000, 0x2000 }) == range(0x1000, 0x3000));
    // mmap: MAP_PRIVATE | MAP_FIXED, and a hint alone
    ck_assert(of(9, false, { 0x1000, 0x2000, 7, 0x12, 3, 0 }) == range(0x1000, 0x3000));
    ck_assert(of(192, true, { 0x1000, 0x2000, 7, 0x12, 3, 0 }) == range(0x1000, 0x3000));
    ck_assert(!of(9, false, { 0x1000, 0x2000, 7, 0x02, 3, 0 }));
    ck_assert(of(90, true, { 0x5000 }) == everything);
    // mremap: moved away, and to a place of its choice
    ck_assert(of(25, false, { 0x1000, 0x2000, 0x4000, 1 }) == range(0x1000, 0x3000));
    ck_assert(of(25, false, { 0x1000, 0x2000, 0x4000, 3 }) == everything);
    // The heap's end, asked for and set
    ck_assert(!of(12, false, { 0 }));
    ck_assert(of(12, false, { 0x555500000000 })->first == 0x555500000000);
    ck_assert(of(12, false, { 0x555500000000 })->second < 0x7f0000000000);
    // System V shared memory, the ways a 64-bit and a 32-bit program have
    ck_assert(!of(30, false, { 1, 0x1000, 0 }));
    ck_assert(of(30, false, { 1, 0x1000, 040000 }) == everything);
    ck_assert(of(67, false, {}) == everything && of(398, true, {}) == everything);
    ck_assert(of(117, true, { 22, 0, 0, 0, 0x1000, 0 }) == everything && !of(117, true, { 1, 0, 0, 0, 0, 0 }));
    ck_assert(of(59, false, { 0x5000, 0, 0 }) == everything && of(linux_x32::SYSCALL_BIT | 545, false, { 3, 0x5000, 0, 0, 0 }) == everything);
    ck_assert(!of(0, false, { 3, 0x5000, 1 }) && !of(999, false, { 1, 2, 3, 4, 5, 6 }));
}
END_TEST

// Windows: the handle of a call that another thread closes before the kernel has looked it up
START_TEST(test_handles_in_progress)
{
    using calls = std::vector<std::string>;
    constexpr vmi_pid_t pid = 100, other = 200;
    syscalls_ns::handles_in_progress<std::string> handles;
    const auto enters = [&](uint32_t tid, addr_t handle, const char* name)
    {
        handles.next_call(tid);
        handles.enter(tid, pid, handle);
        return handles.printed(tid, name);
    };
    const auto closes = [&](uint32_t tid, vmi_pid_t of, addr_t handle)
    {
        handles.next_call(tid);
        return handles.close(tid, of, handle);
    };

    // After it was printed: told once, whatever the low bits of the handle are
    ck_assert(enters(1, 0x40, "write") == 0);
    ck_assert(closes(2, pid, 0x44).empty() && closes(2, other, 0x40).empty());
    ck_assert(closes(2, pid, 0x43) == calls{ "write" });
    ck_assert(closes(3, pid, 0x40).empty());

    // Closed by a call that is in progress still, and by one that is done
    ck_assert(enters(1, 0x40, "write") != 0);
    handles.next_call(2);
    handles.next_call(3);
    ck_assert(enters(1, 0x40, "write") == 0);

    // Between the look at the handle and the record
    handles.next_call(1);
    handles.enter(1, pid, 0x40);
    ck_assert(closes(2, pid, 0x40).empty());
    ck_assert(handles.printed(1, "write") == 2);
    handles.next_call(2);

    // The call was done before; its process is gone
    ck_assert(enters(1, 0x40, "write") == 0);
    handles.next_call(1);
    ck_assert(closes(2, pid, 0x40).empty());
    handles.next_call(2);
    ck_assert(enters(1, 0x40, "write") == 0);
    handles.forget_process(pid);
    ck_assert(closes(2, pid, 0x40).empty());

    // A limit, which is told
    ck_assert(!handles.started_over());
    for (uint32_t tid = 0; tid < handles.MAX; tid++)
        closes(tid, pid, 0x40);
    ck_assert(handles.started_over() && !handles.started_over());
}
END_TEST

Suite* module_cache_suite(void)
{
    Suite* s = suite_create("The modules a Windows syscall was made from");
    TCase* tc = tcase_create("Core");
    tcase_add_test(tc, test_module_cache);
    tcase_add_test(tc, test_module_cache_has_a_limit);
    tcase_add_test(tc, test_module_cache_forgets_what_is_unmapped);
    tcase_add_test(tc, test_unmaps_in_progress);
    tcase_add_test(tc, test_linux_unmapping_calls);
    tcase_add_test(tc, test_handles_in_progress);
    suite_add_tcase(s, tc);
    return s;
}

int main(void)
{
    int number_failed;
    Suite* s;
    SRunner* sr;

    s = syscall_parameters_suite();
    sr = srunner_create(s);
    srunner_add_suite(sr, syscall_parameters_suite());
    srunner_add_suite(sr, syscall_origin_suite());
    srunner_add_suite(sr, linux_compat_suite());
    srunner_add_suite(sr, module_cache_suite());

    srunner_run_all(sr, CK_NORMAL);
    number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
