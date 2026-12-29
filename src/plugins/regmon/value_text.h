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

// UTF-16 as Windows has it, in UTF-8. Half a surrogate pair is replaced, half a unit at the end left out.
static inline std::string utf16_text(const uint8_t* data, size_t size)
{
    auto unit = [&](size_t i)
    {
        return static_cast<uint32_t>(data[i] | data[i + 1] << 8);
    };

    std::string text;
    text.reserve(size / 2);
    for (size_t i = 0; i + 2 <= size; i += 2)
    {
        uint32_t c = unit(i);
        if (c >= 0xd800 && c < 0xdc00 && i + 4 <= size && unit(i + 2) >= 0xdc00 && unit(i + 2) < 0xe000)
        {
            c = 0x10000 + ((c - 0xd800) << 10) + (unit(i + 2) - 0xdc00);
            i += 2;
        }
        else if (c >= 0xd800 && c < 0xe000)
            c = 0xfffd;

        if (c < 0x80)
            text += static_cast<char>(c);
        else if (c < 0x800)
        {
            text += static_cast<char>(0xc0 | c >> 6);
            text += static_cast<char>(0x80 | (c & 0x3f));
        }
        else
        {
            if (c < 0x10000)
                text += static_cast<char>(0xe0 | c >> 12);
            else
            {
                text += static_cast<char>(0xf0 | c >> 18);
                text += static_cast<char>(0x80 | (c >> 12 & 0x3f));
            }
            text += static_cast<char>(0x80 | (c >> 6 & 0x3f));
            text += static_cast<char>(0x80 | (c & 0x3f));
        }
    }
    return text;
}

// Where the first NUL from `from` on is, `size` when there is none
static inline size_t utf16_end(const uint8_t* data, size_t size, size_t from)
{
    for (; from + 2 <= size; from += 2)
        if (!data[from] && !data[from + 1])
            return from;
    return size;
}

/*
 * The data of a string value: what programs take for the string, up to the first NUL, and what is
 * stored behind it. Windows stores as many bytes as the call says, whatever is in them: a string
 * need not end with a NUL, and a program can keep something where the registry editor shows nothing.
 */
static inline std::string string_text(const uint8_t* data, size_t size, std::string* after_nul)
{
    const size_t end = utf16_end(data, size, 0);
    after_nul->clear();
    for (size_t from = end + 2; from < size;)
    {
        const size_t to = utf16_end(data, size, from);
        if (to > from)
            *after_nul += (after_nul->empty() ? "" : " ") + utf16_text(data + from, to - from);
        from = to + 2;
    }
    return utf16_text(data, end);
}

// The strings of a REG_MULTI_SZ, each with a NUL behind it, and one more behind the last
static inline std::string strings_text(const uint8_t* data, size_t size)
{
    std::string text;
    for (size_t from = 0; from + 2 <= size;)
    {
        const size_t to = utf16_end(data, size, from);
        if (from && to == from && to + 4 > size)
            break;
        text += (text.empty() ? "'" : ",'") + utf16_text(data + from, to - from) + "'";
        from = to + 2;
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
