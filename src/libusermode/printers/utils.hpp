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

#ifndef LIBUSERMODE_PRINTERS_UTILS_H
#define LIBUSERMODE_PRINTERS_UTILS_H


#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

std::string escape_str(const std::string& s);

// Bytes as escape_str would print text, but every byte that is not
// printable ASCII as \xHH, 0x80 and above included: a buffer is not UTF-8
std::string escape_bytes(const uint8_t* data, size_t size);

/*
 * UTF-16 text as UTF-8, `size` bytes of it; nothing where it is none. A script
 * has spaces, brackets and keywords whatever language its texts are in, so a
 * quarter of its first characters are ASCII -- none is in ASCII read as UTF-16
 * -- and no NUL is among them.
 */
std::optional<std::string> utf16_text(const uint8_t* buf, size_t size);

// Whether bytes are text of one byte a character, by the first of them: UTF-8, or a code page's
bool is_text(const uint8_t* buf, size_t size);

/*
 * The address a sockaddr holds, as text: "203.0.113.7:443",
 * "[2001:db8::1]:443", an AF_UNIX path, or "@name" for a Linux abstract
 * socket. Nothing for another family, or for fewer bytes than the family's
 * structure. `linux`: the guest's family numbers -- AF_INET6 is 23 on
 * Windows and 10 on Linux; AF_INET (2) and AF_UNIX (1) are the same.
 */
std::optional<std::string> format_sockaddr(const uint8_t* buf, size_t len, bool linux);

/*
 * The fields of an ANSI_STRING { USHORT Length; USHORT MaximumLength; PCHAR
 * Buffer; } from its bytes: Buffer is at 8 in a 64-bit process, after the
 * padding a pointer's alignment asks for, and at 4 in a 32-bit one. False
 * for fewer bytes than the structure.
 */
bool parse_ansi_string(const uint8_t* buf, size_t len, bool is32bit, uint16_t* length, uint64_t* buffer);

/*
 * A SID as text, "S-1-5-32-544": revision, the number of its subauthorities
 * (15 at most), a 48-bit big-endian authority, and those. Nothing for fewer
 * bytes than it has, or for another revision.
 */
constexpr size_t MAX_SID_BYTES = 8 + 15 * 4;
std::optional<std::string> format_sid(const uint8_t* buf, size_t len);

/*
 * th32ProcessID and szExeFile of a PROCESSENTRY32 (`wide`: PROCESSENTRY32W).
 * Its th32DefaultHeapID is a pointer wide, so what follows is 8 bytes further
 * on in a 64-bit process. Nothing when the name is not there.
 */
struct process_entry
{
    uint32_t pid;
    std::string name;
};
constexpr size_t MAX_PROCESS_ENTRY_BYTES = 44 + 260 * 2;
std::optional<process_entry> parse_process_entry(const uint8_t* buf, size_t len, bool is32bit, bool wide);

/*
 * The wide [string] parameters of a marshalled RPC request, in their order, as
 * UTF-8. Each is its maximum count, its offset (0) and its actual count, all
 * 32-bit or, where the two sides speak NDR64, 64-bit, and then that many
 * characters, the last one a NUL. They are found by that shape, so what
 * stands before them (DCOM's ORPCTHIS and its extensions) is not decoded: a
 * string in there is among them, and bits_strings_fit says there is one more
 * than the method has.
 */
struct ndr_text
{
    std::vector<std::string> strings;
    // More than max_strings are there
    bool cut = false;
    // Where an enum after the last string is: at once, in NDR64 4-aligned
    size_t after = 0;
};
ndr_text ndr_strings(const uint8_t* buf, size_t len, size_t max_strings);

/*
 * The name of an interface programs give the BITS service jobs through
 * (bits.h to bits5_0.h), by the 16 bytes of its IID; NULL for any other.
 */
const char* bits_interface(const uint8_t* iid);

/*
 * Whether a method of that interface has as many strings as were found in its
 * message (bits_jobs.py has their names). Not: one is there that could not be
 * read, or one that is no parameter.
 */
bool bits_strings_fit(const std::string& interface, uint32_t method, size_t found);

/*
 * The BSTR parameters of a marshalled COM request, in their order, as UTF-8.
 * Each is a FLAGGED_WORD_BLOB: how many characters there are, how many bytes,
 * how many characters again, and then those, without a NUL; the first count is
 * 64-bit where the two sides speak NDR64. Found by that shape, like
 * ndr_strings. An empty one and a NULL are not among them.
 */
ndr_text ndr_bstrs(const uint8_t* buf, size_t len, size_t max_strings);

/*
 * The name of an interface programs talk to WMI through (MS-WMI), by the 16
 * bytes of its IID; NULL for any other.
 */
const char* wmi_interface(const uint8_t* iid);

/*
 * What a method of that interface has in its request: the fewest and the most
 * strings (an optional one is NULL in some), and whether an object is one of its
 * parameters. Nothing for a method that says nothing about what is asked for.
 */
struct wmi_request
{
    size_t least, most;
    bool object;
};
std::optional<wmi_request> wmi_method(const std::string& interface, uint32_t method);

/*
 * Where in a request the bytes of an IWbemClassObject are (MS-WMIO's
 * EncodingUnit: a signature, the object's length, the object): the values an
 * ExecMethod gives the method, the instance a PutInstance makes. An offset and
 * a size, 0 where there is none; `size` is what is there of it.
 */
struct byte_range
{
    size_t offset = 0, size = 0;
    bool cut = false;
};
byte_range wmi_object(const uint8_t* buf, size_t len);

#endif