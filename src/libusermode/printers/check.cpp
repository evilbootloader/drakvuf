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

#include "utils.hpp"

#include <algorithm>
#include <vector>

#include <check.h>

START_TEST(test_escape_basic)
{
    ck_assert_msg(escape_str("simple") == std::string("simple"), nullptr);
}
END_TEST

START_TEST(test_escape_quoted)
{
    ck_assert_msg(escape_str("\"quoted\"") == std::string("\\\"quoted\\\""), nullptr);
}
END_TEST

START_TEST(test_escape_multiline)
{
    ck_assert_msg(escape_str("line 1\r\nline 2") == std::string("line 1\\r\\nline 2"), nullptr);
}
END_TEST

START_TEST(test_escape_utf_8)
{
    ck_assert_msg(escape_str("простая строка") == std::string("простая строка"), nullptr);
}
END_TEST

START_TEST(test_escape_utf_8_multiline)
{
    ck_assert_msg(escape_str("строка 1\r\nстрока 2") == std::string("строка 1\\r\\nстрока 2"), nullptr);
}
END_TEST

START_TEST(test_escape_utf_8_binary)
{
    ck_assert_msg(escape_str("простая строка \x1f") == std::string("простая строка \\x1F"), nullptr);
}
END_TEST

START_TEST(test_escape_bytes)
{
    const uint8_t data[] = { 'M', 'Z', 0x90, 0x00, '\r', '\n', '"', '\\', 0x7f, 'a' };
    ck_assert(escape_bytes(data, sizeof(data)) == std::string("MZ\\x90\\x00\\r\\n\\\"\\\\\\x7Fa"));
    ck_assert(escape_bytes(data, 0).empty());
}
END_TEST

static bool sockaddr_is(std::vector<uint8_t> bytes, bool linux, const char* expect)
{
    auto text = format_sockaddr(bytes.data(), bytes.size(), linux);
    return expect ? text && *text == expect : !text;
}

START_TEST(test_sockaddr_in)
{
    // AF_INET, port 443, 203.0.113.7, zero padding
    const std::vector<uint8_t> in = { 2, 0, 0x01, 0xbb, 203, 0, 113, 7, 0, 0, 0, 0, 0, 0, 0, 0 };
    ck_assert(sockaddr_is(in, false, "203.0.113.7:443"));
    ck_assert(sockaddr_is(in, true, "203.0.113.7:443"));
    // Short of an address
    ck_assert(sockaddr_is({ 2, 0, 0x01, 0xbb, 203 }, false, nullptr));
}
END_TEST

START_TEST(test_sockaddr_in6)
{
    std::vector<uint8_t> in6 = { 0, 0, 0x00, 0x50, 0, 0, 0, 0,
                                 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                                 0, 0, 0, 0
                               };
    in6[0] = 23;    // Windows' AF_INET6
    ck_assert(sockaddr_is(in6, false, "[2001:db8::1]:80"));
    ck_assert(sockaddr_is(in6, true, nullptr));
    in6[0] = 10;    // Linux's
    ck_assert(sockaddr_is(in6, true, "[2001:db8::1]:80"));
}
END_TEST

START_TEST(test_sockaddr_un)
{
    std::vector<uint8_t> path = { 1, 0 };
    for (char c : std::string("/run/x.sock"))
        path.push_back(c);
    path.push_back(0);
    path.push_back('z');    // past the terminator: not the path's
    ck_assert(sockaddr_is(path, true, "/run/x.sock"));

    // Linux's abstract namespace: a NUL, then the name
    std::vector<uint8_t> abstract = { 1, 0, 0, 'b', 'u', 's', 0 };
    ck_assert(sockaddr_is(abstract, true, "@bus"));
    ck_assert(sockaddr_is(abstract, false, nullptr));

    ck_assert(sockaddr_is({ 17, 0, 1, 2, 3 }, true, nullptr));    // AF_PACKET: not decoded
}
END_TEST

START_TEST(test_ansi_string)
{
    // Length 14, MaximumLength 15, padding, Buffer 0x7ffa54562da0
    const std::vector<uint8_t> x64 = { 14, 0, 15, 0, 0xcc, 0xcc, 0xcc, 0xcc,
                                       0xa0, 0x2d, 0x56, 0x54, 0xfa, 0x7f, 0, 0
                                     };
    uint16_t length = 0;
    uint64_t buffer = 0;
    ck_assert(parse_ansi_string(x64.data(), x64.size(), false, &length, &buffer));
    ck_assert_uint_eq(length, 14);
    ck_assert(buffer == 0x7ffa54562da0);

    // A 32-bit process's: Buffer follows MaximumLength
    const std::vector<uint8_t> x86 = { 0x02, 0x01, 0x03, 0x01, 0x78, 0x56, 0x34, 0x12 };
    ck_assert(parse_ansi_string(x86.data(), x86.size(), true, &length, &buffer));
    ck_assert_uint_eq(length, 0x102);
    ck_assert(buffer == 0x12345678);

    // Short of the structure: the 64-bit one read as far as an unmapped page
    ck_assert(!parse_ansi_string(x64.data(), 12, false, &length, &buffer));
    ck_assert(!parse_ansi_string(x86.data(), 7, true, &length, &buffer));
}
END_TEST

// A marshalled request: 32-bit counts and pointers, or NDR64's
struct request
{
    size_t width;
    std::vector<uint8_t> bytes;

    request& number(uint64_t value, size_t size)
    {
        while (bytes.size() % size)
            bytes.push_back(0xcc);
        for (size_t i = 0; i < size; ++i)
            bytes.push_back(value >> (8 * i));
        return *this;
    }
    request& orpcthis()
    {
        number(5, 2).number(7, 2).number(0, 4).number(0, 4);    // COMVERSION, flags, reserved
        for (uint8_t i = 0; i < 16; ++i)                        // the causality id
            bytes.push_back(0x91 + i);
        return number(0, width);                                // no extensions
    }
    request& string(const std::u16string& s)
    {
        number(s.size() + 1, width).number(0, width).number(s.size() + 1, width);
        for (char16_t c : s)
            number(c, 2);
        return number(0, 2);
    }
    ndr_text read(size_t max = 100) const
    {
        return ndr_strings(bytes.data(), bytes.size(), max);
    }
    // A BSTR: the engine's mark of a pointer, then the FLAGGED_WORD_BLOB
    request& bstr(const std::u16string& s)
    {
        number(0x72657355, width).number(s.size(), width).number(2 * s.size(), 4).number(s.size(), 4);
        for (char16_t c : s)
            number(c, 2);
        return *this;
    }
    ndr_text bstrs(size_t max = 100) const
    {
        return ndr_bstrs(bytes.data(), bytes.size(), max);
    }
    // An IWbemClassObject by value: the OBJREF's length twice, its head, then MS-WMIO's
    request& object(const std::vector<uint8_t>& block, uint32_t said)
    {
        number(0x20000, width).number(48 + 8 + block.size(), width).number(48 + 8 + block.size(), 4);
        number(0x574f454d, 4).number(4, 4);
        for (int i = 0; i < 40; ++i)
            bytes.push_back(0x5a);
        number(0x12345678, 4).number(said, 4);
        bytes.insert(bytes.end(), block.begin(), block.end());
        return *this;
    }
};

using strings = std::vector<std::string>;

static request message(size_t width)
{
    return request{ width, {} };
}

START_TEST(test_ndr_strings)
{
    for (size_t width : { 4, 8 })
    {
        // IBackgroundCopyJob::AddFile
        auto file = message(width).orpcthis().string(u"http://a.example/x").string(u"C:\\x").read();
        ck_assert(file.strings == (strings{ "http://a.example/x", "C:\\x" }) && !file.cut);

        // AddFileSet: the count, the array of pointer pairs, then what they point to
        auto set = message(width);
        set.orpcthis().number(2, 4).number(2, width);
        for (int i = 0; i < 4; ++i)
            set.number(0x20000 + 4 * i, width);
        set.string(u"http://a/1").string(u"C:\\1").string(u"http://a/\u017c\U0001F600").string(u"");
        ck_assert(set.read().strings == (strings{ "http://a/1", "C:\\1", "http://a/\xc5\xbc\xf0\x9f\x98\x80", "" }));
        ck_assert(!set.read(4).cut);
        ck_assert(set.read(3).cut && set.read(3).strings.size() == 3);

        // CreateJob: the type follows the name, for both parities of its length
        for (const auto& name : { u"job", u"job4" })
        {
            auto job = message(width).orpcthis().string(name).number(1, width == 8 ? 4 : 2);
            ck_assert(job.read().after + 2 <= job.bytes.size() && job.bytes[job.read().after] == 1);
        }

        // Half a surrogate pair is no character
        const auto half = std::u16string(u"a") + char16_t(0xd800) + u"b";
        ck_assert(message(width).orpcthis().string(half).read().strings == (strings{ "a\xef\xbf\xbd" "b" }));
        // A maximum above the actual count, as the server takes it too
        auto larger = message(width).orpcthis();
        larger.number(100, width).number(0, width).number(4, width).number('u', 2).number('r', 2).number('l', 2).number(0, 2);
        ck_assert(larger.string(u"C:\\x").read().strings == (strings{ "url", "C:\\x" }));

        // One put before the parameters whose NUL is the high half of the
        // first one's count: both
        auto hidden = message(width);
        hidden.number(0, 8);
        const std::u16string decoy = width == 8 ? u"http://good.\t" : u"http://good.exam\t";
        hidden.string(decoy);
        ck_assert(hidden.bytes.size() % 8 == (width == 8 ? 4 : 0));
        hidden.bytes.resize(hidden.bytes.size() - 4);
        hidden.string(u"http://x");
        ck_assert(hidden.read().strings.size() == 2 && hidden.read().strings[1] == "http://x");

        // GetState: nothing but the header
        ck_assert(message(width).orpcthis().read().strings.empty());
    }
}
END_TEST

START_TEST(test_ndr_strings_none)
{
    const auto whole = message(4).string(u"http://a/x");
    // Every length short of the string, as where a page of the message is not there
    for (size_t size = 0; size < whole.bytes.size(); ++size)
        ck_assert(ndr_strings(whole.bytes.data(), size, 100).strings.empty());
    ck_assert(ndr_strings(whole.bytes.data(), whole.bytes.size(), 100).strings.size() == 1);

    // A count past the end or of 2^63 characters, an offset, no NUL at the end, one before it
    ck_assert(message(4).number(9, 4).number(0, 4).number(9, 4).number('a', 2).number(0, 2).read().strings.empty());
    ck_assert(message(8).number(1ULL << 63, 8).number(0, 8).number(1ULL << 63, 8).number('a', 2).number(0, 2).read().strings.empty());
    ck_assert(message(4).number(2, 4).number(1, 4).number(2, 4).number('a', 2).number(0, 2).read().strings.empty());
    ck_assert(message(4).number(2, 4).number(0, 4).number(2, 4).number('a', 2).number('b', 2).read().strings.empty());
    ck_assert(message(4).number(3, 4).number(0, 4).number(3, 4).number('a', 2).number(0, 2).number(0, 2).read().strings.empty());
}
END_TEST

static std::optional<std::string> utf16(const std::u16string& s, size_t less = 0)
{
    std::vector<uint8_t> bytes;
    for (char16_t c : s)
    {
        bytes.push_back(c & 0xff);
        bytes.push_back(c >> 8);
    }
    return utf16_text(bytes.data(), bytes.size() - less);
}

START_TEST(test_script_text)
{
    ck_assert(utf16(u"IWshShell3.Run(\"calc\");\r\n") == std::string("IWshShell3.Run(\"calc\");\r\n"));
    ck_assert(utf16(u"\ufeffx = 1") == std::string("x = 1") && utf16(std::u16string(u"x\0", 2)) == std::string("x"));
    // A comment and texts in another language, and half a character at the end of what was read
    ck_assert(utf16(u"# \u0437\u0430\u043f\u0443\u0441\u043a\nif (1) {}").has_value());
    ck_assert(utf16(u"abc", 1) == std::string("ab"));
    // None: nothing, ASCII, an executable, UTF-16 with a control character at its start
    ck_assert(!utf16(u"") && !utf16_text(nullptr, 0) && !utf16(u"\x01\x02"));
    const std::string ascii = "Write-Host 'one byte a character'";
    const auto* a = reinterpret_cast<const uint8_t*>(ascii.data());
    ck_assert(!utf16_text(a, ascii.size()) && is_text(a, ascii.size()));
    const uint8_t mz[] = { 'M', 'Z', 0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0xff, 0xff, 0, 0 };
    ck_assert(!utf16_text(mz, sizeof(mz)) && !is_text(mz, sizeof(mz)) && !is_text(mz, 0));
}
END_TEST

START_TEST(test_ndr_bstrs)
{
    for (size_t width : { 4, 8 })
    {
        // IWbemServices::ExecQuery(L"WQL", L"SELECT ...", flags, no context)
        auto query = message(width).orpcthis().bstr(u"WQL").bstr(u"SELECT * FROM Win32_BIOS").number(0x30, 4).number(0, width);
        ck_assert(query.bstrs().strings == (strings{ "WQL", "SELECT * FROM Win32_BIOS" }) && !query.bstrs().cut);
        ck_assert(query.bstrs(1).cut && query.bstrs(1).strings.size() == 1);
        // No [string] is among them, nor the other way round
        ck_assert(query.read().strings.empty() && message(width).orpcthis().string(u"C:\\x").bstrs().strings.empty());
        // Where the last one ends: what comes after it is looked at from there
        ck_assert(message(width).bstr(u"ab").bstrs().after == message(width).bstr(u"ab").bytes.size());

        // Every length short of the string, as where a page of the message is not there
        const auto whole = message(width).bstr(u"Win32_Process");
        for (size_t size = 0; size < whole.bytes.size(); ++size)
            ck_assert(ndr_bstrs(whole.bytes.data(), size, 100).strings.empty());

        // An empty one, a count past the end, counts that do not agree
        ck_assert(message(width).bstr(u"").bstrs().strings.empty());
        ck_assert(message(width).number(0x40000000, width).number(0x80000000, 4).number(0x40000000, 4).number('a', 2).bstrs().strings.empty());
        ck_assert(message(width).number(1, width).number(3, 4).number(1, 4).number('a', 2).number('b', 2).bstrs().strings.empty());
    }
}
END_TEST

START_TEST(test_wmi_object)
{
    const std::vector<uint8_t> block(100, 0x11);
    const auto call = message(4).orpcthis().bstr(u"Win32_Process").bstr(u"Create").object(block, block.size());
    const auto found = wmi_object(call.bytes.data(), call.bytes.size());
    ck_assert(found.size == 108 && !found.cut && found.offset + found.size == call.bytes.size());
    // Longer than what is there of it: what is there
    const auto part = wmi_object(call.bytes.data(), call.bytes.size() - 40);
    ck_assert(part.size == 68 && part.cut);
    const auto huge = message(4).object(block, 0xffffffff);
    ck_assert(wmi_object(huge.bytes.data(), huge.bytes.size()).cut);
    // None: no signature, one without a length behind it, one at the very end
    ck_assert(!wmi_object(block.data(), block.size()).size && !wmi_object(block.data(), 0).size);
    const auto end = message(4).number(0x12345678, 4).number(9, 4);
    ck_assert(!wmi_object(end.bytes.data(), end.bytes.size()).size && !wmi_object(end.bytes.data(), 4).size);
}
END_TEST

START_TEST(test_wmi_interface)
{
    // {9556dc99-828c-11cf-a37e-00aa003240c7} and {f309ad18-d86a-11d0-a075-00c04fb68820} as they are in memory
    uint8_t services[] = { 0x99, 0xdc, 0x56, 0x95, 0x8c, 0x82, 0xcf, 0x11, 0xa3, 0x7e, 0x00, 0xaa, 0x00, 0x32, 0x40, 0xc7 };
    const uint8_t login[] = { 0x18, 0xad, 0x09, 0xf3, 0x6a, 0xd8, 0xd0, 0x11, 0xa0, 0x75, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 };
    ck_assert(wmi_interface(services) == std::string("IWbemServices") && wmi_interface(login) == std::string("IWbemLevel1Login"));
    services[0] ^= 1;
    ck_assert(!wmi_interface(services) && !bits_interface(login));

    const std::string s = "IWbemServices";
    ck_assert(wmi_method(s, 20)->least == 2 && !wmi_method(s, 20)->object && wmi_method(s, 24)->object && wmi_method(s, 14)->object);
    ck_assert(wmi_method(s, 6)->least == 0 && wmi_method(s, 6)->most == 1);
    // QueryObjectSink says nothing, and a number no method has
    ck_assert(!wmi_method(s, 5) && !wmi_method(s, 26) && wmi_method("IWbemLevel1Login", 6) && !wmi_method("IWbemLevel1Login", 24));
}
END_TEST

START_TEST(test_bits_interface)
{
    // {37668d37-507e-4160-9316-26306d150b12} as it is in memory
    uint8_t job[] = { 0x37, 0x8d, 0x66, 0x37, 0x7e, 0x50, 0x60, 0x41, 0x93, 0x16, 0x26, 0x30, 0x6d, 0x15, 0x0b, 0x12 };
    ck_assert(bits_interface(job) == std::string("IBackgroundCopyJob"));
    job[15] ^= 1;
    ck_assert(!bits_interface(job));
}
END_TEST

START_TEST(test_bits_strings_fit)
{
    const std::string job = "IBackgroundCopyJob2", manager = "IBackgroundCopyManager";
    ck_assert(bits_strings_fit(job, 4, 2) && !bits_strings_fit(job, 4, 0) && !bits_strings_fit(job, 4, 1) && !bits_strings_fit(job, 4, 3));
    ck_assert(bits_strings_fit(job, 3, 4) && !bits_strings_fit(job, 3, 0) && !bits_strings_fit(job, 3, 3));
    ck_assert(bits_strings_fit(job, 35, 1) && bits_strings_fit(job, 35, 2) && !bits_strings_fit(job, 35, 0));
    ck_assert(bits_strings_fit(job, 32, 0));
    // GetState, and a method with a number of the other interface
    ck_assert(bits_strings_fit(job, 14, 0));
    ck_assert(bits_strings_fit(manager, 3, 1) && !bits_strings_fit(manager, 3, 0) && bits_strings_fit(manager, 4, 0));
}
END_TEST

START_TEST(test_sid)
{
    // BUILTIN\\Administrators, and a SID of a domain's user
    const uint8_t admins[] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0 };
    ck_assert(format_sid(admins, sizeof(admins)) == std::optional<std::string>("S-1-5-32-544"));
    const uint8_t world[] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xcc };
    ck_assert(format_sid(world, sizeof(world)) == std::optional<std::string>("S-1-1-0"));
    // Fewer bytes than it says, more subauthorities than there can be, no SID
    ck_assert(!format_sid(admins, sizeof(admins) - 1));
    ck_assert(!format_sid(admins, 0));
    uint8_t many[MAX_SID_BYTES] = { 1, 16 };
    ck_assert(!format_sid(many, sizeof(many)));
    many[0] = 2;
    many[1] = 1;
    ck_assert(!format_sid(many, sizeof(many)));
}
END_TEST

START_TEST(test_process_entry)
{
    std::vector<uint8_t> entry(MAX_PROCESS_ENTRY_BYTES);
    entry[8] = 0x34;
    entry[9] = 0x12;
    const char name[] = "evil.exe";
    for (size_t i = 0; name[i]; ++i)
        entry[44 + 2 * i] = name[i];
    auto wide = parse_process_entry(entry.data(), entry.size(), false, true);
    ck_assert(wide && wide->pid == 0x1234 && wide->name == "evil.exe");
    std::vector<uint8_t> narrow(MAX_PROCESS_ENTRY_BYTES);
    std::copy(entry.begin(), entry.begin() + 12, narrow.begin());
    std::copy(name, name + sizeof(name), narrow.begin() + 36);
    auto ansi = parse_process_entry(narrow.data(), narrow.size(), true, false);
    ck_assert(ansi && ansi->pid == 0x1234 && ansi->name == "evil.exe");
    // What precedes an unmapped page, a name without an end, and no name
    auto part = parse_process_entry(entry.data(), 44 + 8, false, true);
    ck_assert(part && part->name == "evil");
    std::fill(entry.begin() + 44, entry.end(), 'A');
    auto endless = parse_process_entry(entry.data(), entry.size(), false, false);
    ck_assert(endless && endless->name.size() == 260);
    ck_assert(!parse_process_entry(entry.data(), 44, false, true));
}
END_TEST

Suite* escape_str_suite(void)
{
    Suite* s;
    TCase* tc_core;

    s = suite_create("Printers");

    /* Core test case */
    tc_core = tcase_create("Core");

    tcase_add_test(tc_core, test_escape_basic);
    tcase_add_test(tc_core, test_escape_quoted);
    tcase_add_test(tc_core, test_escape_multiline);
    tcase_add_test(tc_core, test_escape_utf_8);
    tcase_add_test(tc_core, test_escape_utf_8_multiline);
    tcase_add_test(tc_core, test_escape_utf_8_binary);
    tcase_add_test(tc_core, test_escape_bytes);
    tcase_add_test(tc_core, test_sockaddr_in);
    tcase_add_test(tc_core, test_sockaddr_in6);
    tcase_add_test(tc_core, test_sockaddr_un);
    tcase_add_test(tc_core, test_ansi_string);
    tcase_add_test(tc_core, test_sid);
    tcase_add_test(tc_core, test_process_entry);
    tcase_add_test(tc_core, test_ndr_strings);
    tcase_add_test(tc_core, test_ndr_strings_none);
    tcase_add_test(tc_core, test_script_text);
    tcase_add_test(tc_core, test_ndr_bstrs);
    tcase_add_test(tc_core, test_wmi_object);
    tcase_add_test(tc_core, test_wmi_interface);
    tcase_add_test(tc_core, test_bits_interface);
    tcase_add_test(tc_core, test_bits_strings_fit);

    suite_add_tcase(s, tc_core);

    return s;
}

int main(void)
{
    int number_failed;
    Suite* s;
    SRunner* sr;

    s = escape_str_suite();
    sr = srunner_create(s);

    srunner_run_all(sr, CK_NORMAL);
    number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
