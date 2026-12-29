#ifndef REGMON_VALUE_TEXT_H
#define REGMON_VALUE_TEXT_H

#include <cstddef>
#include <cstdint>
#include <string>

// What is printed of the values a call names or carries. How many there are and
// how large they are is the caller's word, which the kernel has not judged yet.

// The data of one value. Programs are asked to keep what is over 2 KiB in a file
// of its own; malware without a file keeps its payload here.
static constexpr size_t MAX_VALUE_BYTES = 1ULL << 20;
// The names in one call: as many as NtQueryMultipleValueKey takes, each of up to
// 64 KiB, and all of them together
static constexpr uint32_t MAX_NAMES = 65536;
static constexpr size_t MAX_NAMES_BYTES = 1ULL << 20;

// Follows a text that is not whole
static inline std::string cut_mark(uint64_t kept, uint64_t all, const char* what)
{
    return " (cut: " + std::to_string(kept) + " of " + std::to_string(all) + " " + what + ")";
}

static inline std::string hex_text(const uint8_t* data, size_t size)
{
    static const char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(size * 3);
    for (size_t i = 0; i < size; i++)
    {
        if (i)
            text += ' ';
        text += digits[data[i] >> 4];
        text += digits[data[i] & 0xf];
    }
    return text;
}

// `count` names with a comma between them. `read(i, &name)` reads the i-th, or says that there is none:
// the entries behind it are not there either, and the call fails.
template<typename Read>
std::string join_names(uint32_t count, Read&& read)
{
    std::string text;
    uint32_t i = 0;
    for (; i < count && i < MAX_NAMES && text.size() < MAX_NAMES_BYTES; i++)
    {
        std::string name;
        if (!read(i, &name))
            return text;
        if (i)
            text += ',';
        text += name;
    }
    if (i < count)
        text += cut_mark(i, count, "names");
    return text;
}

#endif
