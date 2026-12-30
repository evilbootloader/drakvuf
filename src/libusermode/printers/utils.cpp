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

#include <algorithm>
#include <cstring>
#include <sstream>

#include <arpa/inet.h>
#include <sys/socket.h>

#include "utils.hpp"


std::string escape_str(const std::string& s)
{
    char const* const hexdig = "0123456789ABCDEF";
    std::stringstream os;

    for (unsigned char c : s)
    {
        switch (c)
        {
            case '\\':
                os << "\\\\";
                break;
            case '\t':
                os << "\\t";
                break;
            case '\r':
                os << "\\r";
                break;
            case '\n':
                os << "\\n";
                break;
            case '"':
                os << "\\\"";
                break;
            default:
                if (c < ' ')
                    os << "\\x" << hexdig[c >> 4] << hexdig[c & 0xF];
                else
                    os << c;
                break;
        }
    }

    return os.str();
}

std::string escape_bytes(const uint8_t* data, size_t size)
{
    char const* const hexdig = "0123456789ABCDEF";
    std::string out;
    out.reserve(size);
    for (size_t i = 0; i < size; ++i)
    {
        const unsigned char c = data[i];
        switch (c)
        {
            case '\\':
                out += "\\\\";
                break;
            case '\t':
                out += "\\t";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\n':
                out += "\\n";
                break;
            case '"':
                out += "\\\"";
                break;
            default:
                if (c < ' ' || c > '~')
                {
                    out += "\\x";
                    out += hexdig[c >> 4];
                    out += hexdig[c & 0xF];
                }
                else
                    out += static_cast<char>(c);
                break;
        }
    }
    return out;
}

bool parse_ansi_string(const uint8_t* buf, size_t len, bool is32bit, uint16_t* length, uint64_t* buffer)
{
    const size_t at = is32bit ? 4 : 8;
    const size_t width = is32bit ? 4 : 8;
    if (len < at + width)
        return false;

    *length = buf[0] | (buf[1] << 8);
    *buffer = 0;
    for (size_t i = 0; i < width; i++)
        *buffer |= static_cast<uint64_t>(buf[at + i]) << (8 * i);
    return true;
}

static std::string utf16le_to_utf8(const uint8_t* buf, size_t units)
{
    std::string out;
    out.reserve(units);
    for (size_t i = 0; i < units; ++i)
    {
        uint32_t c = buf[2 * i] | (buf[2 * i + 1] << 8);
        if (c >= 0xd800 && c < 0xe000)
        {
            // Half a pair alone is no character: U+FFFD, the record stays UTF-8
            const uint32_t low = c < 0xdc00 && i + 1 < units ? buf[2 * i + 2] | (buf[2 * i + 3] << 8) : 0;
            const bool pair = low >= 0xdc00 && low < 0xe000;
            c = pair ? 0x10000 + ((c - 0xd800) << 10) + (low - 0xdc00) : 0xfffd;
            i += pair;
        }
        if (c < 0x80)
            out += static_cast<char>(c);
        else if (c < 0x800)
        {
            out += static_cast<char>(0xc0 | (c >> 6));
            out += static_cast<char>(0x80 | (c & 0x3f));
        }
        else if (c < 0x10000)
        {
            out += static_cast<char>(0xe0 | (c >> 12));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
            out += static_cast<char>(0x80 | (c & 0x3f));
        }
        else
        {
            out += static_cast<char>(0xf0 | (c >> 18));
            out += static_cast<char>(0x80 | ((c >> 12) & 0x3f));
            out += static_cast<char>(0x80 | ((c >> 6) & 0x3f));
            out += static_cast<char>(0x80 | (c & 0x3f));
        }
    }
    return out;
}

static bool is_control(uint16_t c)
{
    return c < 0x20 && c != '\t' && c != '\r' && c != '\n' && c != '\f' && c != '\v';
}

std::optional<std::string> utf16_text(const uint8_t* buf, size_t size)
{
    constexpr size_t LOOKED_AT = 256;
    size_t units = size / 2;
    // A byte order mark, and the NUL a string of the caller's ends in
    if (units && buf[0] == 0xff && buf[1] == 0xfe)
    {
        buf += 2;
        units--;
    }
    while (units && !buf[2 * units - 2] && !buf[2 * units - 1])
        units--;
    const size_t looked = std::min(units, LOOKED_AT);
    size_t ascii = 0;
    for (size_t i = 0; i < looked; ++i)
    {
        const uint16_t c = buf[2 * i] | (buf[2 * i + 1] << 8);
        if (is_control(c))
            return {};
        ascii += c < 0x80;
    }
    if (!looked || ascii * 4 < looked)
        return {};
    return utf16le_to_utf8(buf, units);
}

bool is_text(const uint8_t* buf, size_t size)
{
    return size && std::none_of(buf, buf + std::min<size_t>(size, 512), is_control);
}

std::optional<std::string> format_sid(const uint8_t* buf, size_t len)
{
    if (len < 8 || buf[0] != 1 || buf[1] > 15 || len < 8 + buf[1] * size_t(4))
        return {};
    uint64_t authority = 0;
    for (size_t i = 2; i < 8; ++i)
        authority = authority << 8 | buf[i];
    std::string out = "S-1-" + std::to_string(authority);
    for (size_t i = 0; i < buf[1]; ++i)
    {
        uint32_t sub;
        memcpy(&sub, buf + 8 + 4 * i, sizeof(sub));
        out += "-" + std::to_string(sub);
    }
    return out;
}

std::optional<process_entry> parse_process_entry(const uint8_t* buf, size_t len, bool is32bit, bool wide)
{
    const size_t at = is32bit ? 36 : 44;
    const size_t width = wide ? 2 : 1;
    if (len < at + width)
        return {};
    process_entry out;
    memcpy(&out.pid, buf + 8, sizeof(out.pid));
    size_t units = 0;
    while (units < 260 && at + (units + 1) * width <= len && (buf[at + units * width] || (wide && buf[at + units * width + 1])))
        ++units;
    out.name = wide ? utf16le_to_utf8(buf + at, units) : std::string(reinterpret_cast<const char*>(buf + at), units);
    return out;
}

// The characters of the string whose counts, `width` bytes each, are at `at`,
// its NUL included; 0 where there is none
static size_t ndr_string_at(const uint8_t* buf, size_t len, size_t at, size_t width)
{
    if (at % width || len - at < 3 * width)
        return 0;
    uint64_t counts[3];
    if (width == 8)
        memcpy(counts, buf + at, sizeof(counts));
    else
    {
        uint32_t narrow[3];
        memcpy(narrow, buf + at, sizeof(narrow));
        std::copy(narrow, narrow + 3, counts);
    }
    const size_t text = at + 3 * width;
    if (!counts[2] || counts[0] < counts[2] || counts[1] || counts[2] > (len - text) / 2)
        return 0;
    // Stops at the first NUL, and the counts of a string that would begin
    // further on hold one: no byte is looked at for more than one of them
    size_t end = 0;
    while (end < counts[2] && (buf[text + 2 * end] || buf[text + 2 * end + 1]))
        ++end;
    if (end + 1 != counts[2])
        return 0;
    // The maximum is the actual count in what the proxies marshal. A larger
    // one does for the server, but AddFileSet's own count of two files, after
    // an ORPCTHIS without extensions, has that shape too: only where there is
    // text, of two characters or more
    if (counts[0] != counts[2])
        for (size_t i = 0; i < std::max<size_t>(end, 2); ++i)
        {
            const uint16_t unit = i < end ? buf[text + 2 * i] | (buf[text + 2 * i + 1] << 8) : 0;
            if (unit < 0x20 && unit != '\t' && unit != '\r' && unit != '\n')
                return 0;
        }
    return counts[2];
}

ndr_text ndr_strings(const uint8_t* buf, size_t len, size_t max_strings)
{
    ndr_text out;
    for (size_t at = 0; at < len; at += 4)
    {
        size_t width = 4;
        size_t units = ndr_string_at(buf, len, at, width);
        if (!units)
            units = ndr_string_at(buf, len, at, width = 8);
        if (!units)
            continue;
        if (out.strings.size() == max_strings)
        {
            out.cut = true;
            break;
        }
        const size_t text = at + 3 * width;
        const size_t end = text + 2 * units;
        out.strings.push_back(utf16le_to_utf8(buf + text, units - 1));
        out.after = width == 8 ? (end + 3) & ~size_t(3) : end;
        // The next parameter's alignment, and the loop's own step. Where the
        // string ends on it, from the string's last four bytes on: its NUL can
        // be the high half of the next one's count, when it is a string put
        // before the parameters to hide the first of them.
        at = (end % 4 ? ((end + 3) & ~size_t(3)) : end - 4) - 4;
    }
    return out;
}

static uint32_t le32(const uint8_t* buf)
{
    uint32_t value;
    memcpy(&value, buf, sizeof(value));
    return value;
}

ndr_text ndr_bstrs(const uint8_t* buf, size_t len, size_t max_strings)
{
    ndr_text out;
    for (size_t at = 0; at < len && len - at >= 12; at += 4)
    {
        const uint32_t units = le32(buf + at);
        if (!units || units > len / 2)
            continue;
        size_t text = 0;
        if (le32(buf + at + 4) == 2 * units && le32(buf + at + 8) == units)
            text = at + 12;
        else if (at % 8 == 0 && len - at >= 16 && !le32(buf + at + 4) && le32(buf + at + 8) == 2 * units && le32(buf + at + 12) == units)
            text = at + 16;
        if (!text || units > (len - text) / 2)
            continue;
        if (out.strings.size() == max_strings)
        {
            out.cut = true;
            break;
        }
        out.strings.push_back(utf16le_to_utf8(buf + text, units));
        out.after = text + 2 * size_t(units);
        at = ((out.after + 3) & ~size_t(3)) - 4;
    }
    return out;
}

std::optional<wmi_request> wmi_method(const std::string& interface, uint32_t method)
{
    if (interface == "IWbemLevel1Login")
        return method == 6 ? std::make_optional(wmi_request{ 1, 2, false }) : std::nullopt;     // NTLMLogin(namespace, locale)
    switch (method)
    {
        case 3:             // OpenNamespace
        case 6: case 7:     // GetObject, and here and below the same with a sink for the answer: ...Async
        case 10: case 11:   // DeleteClass
        case 16: case 17:   // DeleteInstance
        case 18: case 19:   // CreateInstanceEnum
            return wmi_request{ 0, 1, false };
        case 8: case 9:     // PutClass
        case 14: case 15:   // PutInstance
            return wmi_request{ 0, 0, true };
        case 20: case 21:   // ExecQuery(language, query)
        case 22: case 23:   // ExecNotificationQuery
            return wmi_request{ 2, 2, false };
        case 24: case 25:   // ExecMethod(object, method, ..., the method's parameters)
            return wmi_request{ 2, 2, true };
        default:
            return {};
    }
}

byte_range wmi_object(const uint8_t* buf, size_t len)
{
    constexpr uint32_t SIGNATURE = 0x12345678;
    constexpr size_t HEAD = 8;
    for (size_t at = 0; at < len && len - at > HEAD; at += 4)
    {
        const size_t size = le32(buf + at + 4);
        if (le32(buf + at) == SIGNATURE && size)
            return { at, std::min(size + HEAD, len - at), size + HEAD > len - at };
    }
    return {};
}

bool bits_strings_fit(const std::string& interface, uint32_t method, size_t found)
{
    if (interface == "IBackgroundCopyManager")
        return method != 3 || found == 1;       // CreateJob
    switch (method)
    {
        case 3:         // AddFileSet, a URL and a file each
            return found && found % 2 == 0;
        case 4:         // AddFile
        case 43:        // ReplaceRemotePrefix
        case 44:        // AddFileWithRanges
            return found == 2;
        case 17:        // SetDisplayName
        case 19:        // SetDescription
        case 39:        // SetReplyFileName
            return found == 1;
        case 35:        // SetNotifyCmdLine, the parameters can be NULL
            return found == 1 || found == 2;
        case 32:        // SetProxySettings
        case 41:        // SetCredentials, all can be NULL
            return found <= 2;
        default:
            return true;
    }
}

namespace
{
struct guid
{
    uint32_t data1;
    uint16_t data2, data3;
    uint8_t data4[8];
};
static_assert(sizeof(guid) == 16, "as in guest memory");

struct named_guid
{
    guid id;
    const char* name;
};
}

template <size_t N>
static const char* find_guid(const named_guid (&known)[N], const uint8_t* iid)
{
    for (const auto& entry : known)
        if (!memcmp(&entry.id, iid, sizeof(guid)))
            return entry.name;
    return nullptr;
}

const char* wmi_interface(const uint8_t* iid)
{
    static const named_guid known[] =
    {
        { { 0x9556dc99, 0x828c, 0x11cf, { 0xa3, 0x7e, 0x00, 0xaa, 0x00, 0x32, 0x40, 0xc7 } }, "IWbemServices" },
        { { 0xf309ad18, 0xd86a, 0x11d0, { 0xa0, 0x75, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } }, "IWbemLevel1Login" },
    };
    return find_guid(known, iid);
}

const char* bits_interface(const uint8_t* iid)
{
    static const named_guid known[] =
    {
        { { 0x37668d37, 0x507e, 0x4160, { 0x93, 0x16, 0x26, 0x30, 0x6d, 0x15, 0x0b, 0x12 } }, "IBackgroundCopyJob" },
        { { 0x54b50739, 0x686f, 0x45eb, { 0x9d, 0xff, 0xd6, 0xa9, 0xa0, 0xfa, 0xa9, 0xaf } }, "IBackgroundCopyJob2" },
        { { 0x443c8934, 0x90ff, 0x48ed, { 0xbc, 0xde, 0x26, 0xf5, 0xc7, 0x45, 0x00, 0x42 } }, "IBackgroundCopyJob3" },
        { { 0x659cdeae, 0x489e, 0x11d9, { 0xa9, 0xcd, 0x00, 0x0d, 0x56, 0x96, 0x52, 0x51 } }, "IBackgroundCopyJob4" },
        { { 0xe847030c, 0xbbba, 0x4657, { 0xaf, 0x6d, 0x48, 0x4a, 0xa4, 0x2b, 0xf1, 0xfe } }, "IBackgroundCopyJob5" },
        { { 0x5ce34c0d, 0x0dc9, 0x4c1f, { 0x89, 0x7c, 0xda, 0xa1, 0xb7, 0x8c, 0xee, 0x7c } }, "IBackgroundCopyManager" },
    };
    return find_guid(known, iid);
}

std::optional<std::string> format_sockaddr(const uint8_t* buf, size_t len, bool linux)
{
    if (len < 2)
        return {};

    // sa_family: a little-endian 16-bit number on both systems
    const unsigned family = buf[0] | (buf[1] << 8);
    const unsigned af_inet6 = linux ? 10 : 23;
    auto port = [&]()
    {
        return std::to_string((buf[2] << 8) | buf[3]);
    };
    char text[INET6_ADDRSTRLEN] = {};

    if (family == 2 && len >= 8)
    {
        if (!inet_ntop(AF_INET, buf + 4, text, sizeof(text)))
            return {};
        return std::string(text) + ":" + port();
    }
    if (family == af_inet6 && len >= 24)
    {
        if (!inet_ntop(AF_INET6, buf + 8, text, sizeof(text)))
            return {};
        return "[" + std::string(text) + "]:" + port();
    }
    if (family == 1 && len > 2)
    {
        // sun_path: NUL-terminated, or on Linux a NUL then an abstract name
        const char* path = reinterpret_cast<const char*>(buf + 2);
        const size_t max = len - 2;
        if (path[0])
            return std::string(path, strnlen(path, max));
        if (linux && max > 1 && path[1])
            return "@" + std::string(path + 1, strnlen(path + 1, max - 1));
        return {};
    }
    return {};
}
