#ifndef APIMON_LAST_ERROR_H
#define APIMON_LAST_ERROR_H

#include <cstdint>
#include <cstring>
#include <optional>
#include <string>

#include "unwind.h"

/*
 * Whether `value` is one of the two that Win32 functions fail with and that say
 * nothing else about why: FALSE or a null handle, and -1 (SOCKET_ERROR,
 * INVALID_HANDLE_VALUE). The error is then in the thread's TEB. For most calls
 * neither is so, and the TEB is not read for them. Not the functions whose
 * return is the error itself, with 0 for none: ntdll's, the registry's and
 * GetLastError, which is one call in ten; nor GetCurrentProcess, always -1.
 */
inline bool returns_no_reason(const std::string& name, uint64_t value)
{
    static const char* const OWN[] = { "Nt", "Zw", "Ldr", "Rtl", "Reg", "GetLastError", "WSAGetLastError", "GetCurrentProcess" };
    for (const char* own : OWN)
        if (name.compare(0, strlen(own), own) == 0)
            return false;
    // A BOOL and a SOCKET_ERROR are 32 bits, what is above them is left over
    const auto low = static_cast<uint32_t>(value);
    return low == 0 || low == 0xffffffff;
}

/*
 * What GetLastError would return on the thread whose TEB is at `teb` (the base
 * of GS in a 64-bit process, of FS in a 32-bit one, WoW64's too: it has a TEB of
 * its own, and the 64-bit one's value is not what the program sees). Winsock's
 * errors are there as well. The offsets are the same in every Windows. Nothing
 * where it cannot be read, or where that is no TEB: one holds its own address.
 */
inline std::optional<uint32_t> read_last_error(const x64_unwind::reader& read, uint64_t teb, bool is32)
{
    const uint64_t self_at = is32 ? 0x18 : 0x30, value_at = is32 ? 0x34 : 0x68;
    const size_t word = is32 ? 4 : 8;
    uint8_t part[0x68 + 4 - 0x30];
    const size_t size = value_at + sizeof(uint32_t) - self_at;
    if (!teb || !read(teb + self_at, part, size))
        return {};
    uint64_t self = 0;
    memcpy(&self, part, word);
    if (self != teb)
        return {};
    uint32_t value;
    memcpy(&value, part + size - sizeof(value), sizeof(value));
    return value;
}

#endif
