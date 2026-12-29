#ifndef PLUGINS_HELPERS_COUNTED_STRING_H
#define PLUGINS_HELPERS_COUNTED_STRING_H

#include <string>

#include <libvmi/libvmi.h>

/*
 * The text of a Windows string, which is counted and may have a NUL anywhere: the kernel takes all
 * of it for a name, and what a program hides behind a NUL no tool that reads C strings shows. A NUL
 * is the four characters `\x00` here, as capemon logs it. `string` in UTF-8, as drakvuf_read_unicode
 * returns it.
 */
inline std::string counted_text(const unicode_string_t* string)
{
    std::string out;
    if (!string || !string->contents)
        return out;
    out.reserve(string->length);
    for (size_t i = 0; i < string->length; i++)
    {
        if (string->contents[i])
            out += static_cast<char>(string->contents[i]);
        else
            out += "\\x00";
    }
    return out;
}

#endif
