#ifndef REGMON_KERNEL_COPY_H
#define REGMON_KERNEL_COPY_H

#include <cstddef>
#include <cstdint>
#include <string>

// Whether the program can't write there. `width`: the kernel's pointers', in bytes.
static inline bool is_kernel_address(uint64_t address, size_t width)
{
    return width == 8 ? address >> 47 == 0x1ffff : address >= 0x80000000 && address <= 0xffffffff;
}

// Whether the kernel took the name that the program gave. A name of nothing but NULs is printed as
// an empty one, and the kernel cuts them off: the value without a name.
static inline bool is_same_value_name(const std::string& given, const std::string& taken)
{
    auto is_default = [](const std::string& name)
    {
        return name.empty() || name == "(Default)";
    };
    return given == taken || (is_default(given) && is_default(taken));
}

#endif
