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

#include <inttypes.h>
#include <assert.h>
#include <vector>
#include <string>
#include <algorithm>

#include "plugins/plugins.h"
#include "plugins/output_format.h"
#include "plugins/plugin_utils.h"
#include "plugins/helpers/hooks.h"
#include "plugins/helpers/object_attributes.h"

#include "regmon.h"
#include "kernel_copy.h"
#include "value_text.h"

enum RegistryValueTypes
{
    REG_NONE = 0,
    REG_SZ,
    REG_EXPAND_SZ,
    REG_BINARY,
    REG_DWORD,
    REG_DWORD_LITTLE_ENDIAN = REG_DWORD,
    REG_DWORD_BIG_ENDIAN,
    REG_LINK,
    REG_MULTI_SZ,
    REG_RESOURCE_LIST,
    REG_FULL_RESOURCE_DESCRIPTOR,
    REG_RESOURCE_REQUIREMENTS_LIST,
    REG_QWORD,
    REG_QWORD_LITTLE_ENDIAN = REG_QWORD
};

enum
{
    //REG_OPTION_NON_VOLATILE = 0x00000000,
    REG_OPTION_VOLATILE = 0x00000001,
    REG_OPTION_CREATE_LINK = 0x00000002,
    REG_OPTION_BACKUP_RESTORE = 0x00000004,
    REG_OPTION_OPEN_LINK = 0x00000008,
    REG_OPTION_DONT_VIRTUALIZE = 0x00000010,
};

static const flags_str_t reg_options =
{
    //REGISTER_FLAG(REG_OPTION_NON_VOLATILE),
    REGISTER_FLAG(REG_OPTION_VOLATILE),
    REGISTER_FLAG(REG_OPTION_CREATE_LINK),
    REGISTER_FLAG(REG_OPTION_BACKUP_RESTORE),
    REGISTER_FLAG(REG_OPTION_OPEN_LINK),
    REGISTER_FLAG(REG_OPTION_DONT_VIRTUALIZE)
};

void regmon::print_registry_call_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, char const* key_name, char const* value_name, char const* value, uint32_t reg_opts, const rare_t& rare)
{
    auto optional = [](char const* text)
    {
        return text ? std::optional(fmt::Qstr(text)) : std::nullopt;
    };
    std::string flags;
    if (reg_opts)
        flags = parse_flags(reg_opts, reg_options, this->m_output_format);

    // In a record of its own form: there are a hundred thousand of the other in a trace
    if (rare.after_nul || rare.unread || rare.name_at_entry || rare.value_at_entry)
    {
        fmt::print(this->m_output_format, "regmon", drakvuf, info,
            keyval("Key", fmt::Qstr(key_name)),
            keyval("ValueName", optional(value_name)),
            keyval("Value", optional(value)),
            keyval("ValueAfterNul", optional(rare.after_nul)),
            keyval("Unread", optional(rare.unread)),
            keyval("ValueNameAtEntry", optional(rare.name_at_entry)),
            keyval("ValueAtEntry", optional(rare.value_at_entry)),
            keyval("ReadFrom", optional(rare.read_from)),
            flagsval("RegOptions", flags)
        );
        return;
    }

    fmt::print(this->m_output_format, "regmon", drakvuf, info,
        keyval("Key", fmt::Qstr(key_name)),
        keyval("ValueName", optional(value_name)),
        keyval("Value", optional(value)),
        flagsval("RegOptions", flags)
    );
}

/*
 * A program can have a name or data in a page that nobody has touched yet. At the entry of the call
 * it can't be read then. At the return it can: the kernel has brought the page in, to read it itself.
 *
 * `attempt(info, last)` prints the record. False if something can't be read, and nothing is printed,
 * unless it is the `last` one.
 */
event_response_t regmon::now_or_at_return(drakvuf_trap_info_t* info, std::function<bool(drakvuf_trap_info_t*, bool)> attempt)
{
    if (attempt(info, false))
        return VMI_EVENT_RESPONSE_NONE;

    auto at_return = [attempt](drakvuf_trap_info_t* now)
    {
        attempt(now, true);
    };
    if (!follow(info, true, 0, at_return))
        attempt(info, true);
    return VMI_EVENT_RESPONSE_NONE;
}

bool regmon::follow(drakvuf_trap_info_t* info, bool unprinted, size_t bytes, std::function<void(drakvuf_trap_info_t*)> at_return, std::shared_ptr<value_write_t> write)
{
    if (this->followed.size() >= MAX_FOLLOWED_CALLS || this->followed_bytes + bytes > MAX_FOLLOWED_BYTES)
        return false;

    auto hook = createReturnHook<followed_call_t>(info, &regmon::return_cb, info->trap->name);
    if (!hook)
        return false;

    auto call = libhook::GetTrapParams<followed_call_t>(hook->trap_);
    call->at_return = std::move(at_return);
    call->unprinted = unprinted;
    call->bytes = bytes;
    call->write = std::move(write);
    const auto id = make_hook_id(info, call->target_rsp);
    // The thread can have left an earlier call without returning from it
    forget(id);
    this->followed[id] = std::move(hook);
    this->followed_bytes += bytes;
    return true;
}

// A call that has not returned and is not waited for any more
void regmon::forget(const std::pair<uint64_t, addr_t>& id)
{
    auto it = this->followed.find(id);
    if (it == this->followed.end())
        return;
    auto call = libhook::GetTrapParams<followed_call_t>(it->second->trap_);
    this->never_returned += call->unprinted;
    this->followed_bytes -= call->bytes;
    this->followed.erase(it);
}

event_response_t regmon::return_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto call = libhook::GetTrapParams<followed_call_t>(info);
    const auto id = make_hook_id(info, call->target_rsp);
    call->at_return(info);
    call->unprinted = false;
    forget(id);
    return VMI_EVENT_RESPONSE_NONE;
}

// The write or deletion of a value that the thread is in: the innermost one, a driver that filters the
// registry can make one of its own meanwhile
regmon::followed_call_t* regmon::find_value_write(drakvuf_trap_info_t* info)
{
    // The call's make_hook_id. By now the thread can be attached to the Registry process, which the hives are mapped in
    const std::pair<uint64_t, addr_t> here(static_cast<uint64_t>(info->proc_data.pid) << 32 | info->proc_data.tid, info->regs->rsp);
    for (auto it = this->followed.lower_bound(here); it != this->followed.end() && it->first.first == here.first; ++it)
    {
        auto call = libhook::GetTrapParams<followed_call_t>(it->second->trap_);
        if (call->write)
            return call;
    }
    return nullptr;
}

/*
 * What the kernel is about to store. In memory of its own it is what will be stored, whatever the
 * program does to its buffers. What it has not copied by now is compared at the return of the call,
 * as well as that can be done.
 */
void regmon::take_kernel_copy(drakvuf_trap_info_t* info, followed_call_t& call, addr_t name, const std::optional<data_argument_t>& data)
{
    const size_t width = drakvuf_get_address_width(this->drakvuf);
    uint16_t length = 0;
    addr_t text = 0;
    if (is_kernel_address(name, width))
    {
        auto vmi = vmi_lock_guard(this->drakvuf);
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = name
        );
        // UNICODE_STRING.Buffer follows two lengths, and is aligned
        if (VMI_SUCCESS != vmi_read_16(vmi, &ctx, &length) || (ctx.addr = name + width, VMI_SUCCESS != vmi_read_addr(vmi, &ctx, &text)))
            name = 0;
    }

    registry_value_t& taken = call.write->taken;
    if (is_kernel_address(name, width) && (!length || is_kernel_address(text, width)))
        taken.name = get_value_name(this->drakvuf, info, name);

    std::string value;
    if (data && (!data->size || is_kernel_address(data->addr, width)) &&
        get_data_as_string(this->drakvuf, info, data->type, data->addr, data->size, &value, &taken.after_nul))
    {
        call.bytes += value.size() + taken.after_nul.size();
        this->followed_bytes += value.size() + taken.after_nul.size();
        taken.data = std::move(value);
    }

    if (!taken.name || (data && !taken.data))
        say_once(this->said_no_copy, "the kernel's own copy of a registry value could not be read: one that is changed during the call, "
            "and back before it returns, is not seen");
}

// In a record of its own, when it is first of use: a trace may have no such call
void regmon::say_once(bool& said, const char* what)
{
    if (said)
        return;
    said = true;
    fmt::print(this->m_output_format, "regmon", this->drakvuf, nullptr,
        keyval("Event", fmt::Rstr("not_tracked")),
        keyval("Reason", fmt::Qstr(what))
    );
}

bool regmon::stop_impl()
{
    while (!this->followed.empty())
        forget(this->followed.begin()->first);

    auto report = [&](size_t calls, const char* what)
    {
        if (calls)
            fmt::print(this->m_output_format, "regmon", drakvuf, nullptr,
                keyval("Event", fmt::Rstr("not_tracked")),
                keyval("Reason", fmt::Qstr(std::to_string(calls) + what))
            );
    };
    report(this->never_returned, " registry calls whose names or data could not be read at first have not returned: they are in no record");
    report(this->not_compared, " registry values were written or deleted while too many such calls had not returned: whether their names or data were changed meanwhile is not known");
    return pluginex::stop_impl();
}

// To be asked for at the entry of a call: at the return a renamed key has its new name, and another
// thread can have closed the handle
std::optional<std::string> regmon::get_key_path(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t key_handle)
{
    if (!key_handle)
        return {};
    gchar* key_path = drakvuf_reg_keyhandle_path( drakvuf, info, key_handle );
    if (!key_path)
        return {};
    std::string key = key_path;
    g_free(key_path);
    return key;
}

event_response_t regmon::log_reg_impl( drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    uint64_t key_handle,
    char const* value_name,
    char const* data, const rare_t& rare )
{
    if (auto key = get_key_path(drakvuf, info, key_handle))
        print_registry_call_info(drakvuf, info, key->c_str(), value_name, data, 0, rare);
    return 0;
}

// A text all the same: the report takes a value without a name for the default one
static constexpr char UNREAD_NAME[] = "(unread)";

// None if it can't be read. "(Default)" is the value without a name, and nothing else.
std::optional<std::string> regmon::get_value_name(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t value_name_addr)
{
    if (!value_name_addr)
        return "(Default)";

    unicode_string_t* us = drakvuf_read_unicode(drakvuf, info, value_name_addr);
    if (!us)
        return {};
    std::string name = us->length > 0 ? reinterpret_cast<char const*>(us->contents) : "(Default)";
    vmi_free_unicode_str(us);
    return name;
}

event_response_t regmon::log_reg_key( drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    uint64_t key_handle)
{
    return log_reg_impl(drakvuf, info, key_handle, nullptr, nullptr);
}

event_response_t regmon::log_reg_key_value( drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    uint64_t key_handle, addr_t value_name_addr )
{
    auto key = get_key_path(drakvuf, info, key_handle);
    if (!key) return 0;

    return now_or_at_return(info, [=](drakvuf_trap_info_t* now, bool last)
    {
        auto name = get_value_name(drakvuf, now, value_name_addr);
        if (!name && !last)
            return false;
        rare_t rare;
        rare.unread = name ? nullptr : "ValueName";
        print_registry_call_info(drakvuf, now, key->c_str(), name ? name->c_str() : UNREAD_NAME, nullptr, 0, rare);
        return true;
    });
}

// False if something of it can't be read. No path if the call names no key, which is no call the kernel takes.
bool regmon::get_key_path_from_attr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t attr, char** key_path)
{
    *key_path = nullptr;
    if (!attr) return true;

    auto vmi = vmi_lock_guard(drakvuf);

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3
    );

    addr_t key_handle;
    ctx.addr = attr + this->objattr_root;
    if ( VMI_FAILURE == vmi_read_addr(vmi, &ctx, &key_handle) )
        return false;

    addr_t key_name_addr;
    ctx.addr = attr + this->objattr_name;
    if ( VMI_FAILURE == vmi_read_addr(vmi, &ctx, &key_name_addr) )
        return false;
    if (!key_name_addr)
        return true;

    unicode_string_t* us = drakvuf_read_unicode( drakvuf, info, key_name_addr );
    if ( !us )
        return false;

    gchar* key_root_p = drakvuf_reg_keyhandle_path( drakvuf, info, key_handle );
    *key_path = g_strdup_printf("%s%s%s",
            key_root_p ?: "",
            key_root_p ? "\\" : "",
            (const char*)us->contents ?: "");
    g_free(key_root_p);
    vmi_free_unicode_str(us);

    return true;
}

event_response_t regmon::log_reg_objattr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t attr, uint32_t reg_opts)
{
    return now_or_at_return(info, [=](drakvuf_trap_info_t* now, bool last)
    {
        char* key_path;
        rare_t rare;
        if (!get_key_path_from_attr(drakvuf, now, attr, &key_path))
        {
            if (!last)
                return false;
            // A text all the same: `Key` is what this plugin's records are read by
            rare.unread = "Key";
            key_path = g_strdup("");
        }

        if (key_path)
            print_registry_call_info(drakvuf, now, key_path, nullptr, nullptr, reg_opts, rare);

        g_free(key_path);
        return true;
    });
}

bool regmon::get_data_as_string( drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    uint32_t type, addr_t data_addr, size_t data_size, std::string* data, std::string* after_nul )
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = data_addr
    );

    const size_t full_size = data_size;
    data_size = std::min(data_size, MAX_VALUE_BYTES);
    std::vector<uint8_t> bytes(data_size, 0);
    if (data_size)
    {
        auto vmi = vmi_lock_guard(drakvuf);
        size_t bytes_read = 0;
        if ( VMI_FAILURE == vmi_read(vmi, &ctx, data_size, bytes.data(), &bytes_read) )
        {
            PRINT_DEBUG("[REGMON] Error reading data, expected %zu bytes, but actually read %zu\n", data_size, bytes_read);
            return false;
        }
    }

    if ((type == REG_SZ) || (type == REG_LINK) || (type == REG_EXPAND_SZ))
        *data = string_text(bytes.data(), bytes.size(), after_nul);
    else if (type == REG_MULTI_SZ)
        *data = strings_text(bytes.data(), bytes.size());
    else
        *data = hex_text(bytes.data(), bytes.size());

    if (data_size < full_size)
        *data += cut_mark(data_size, full_size, "bytes");
    return true;
}

// Reads what `value` has not yet. False if something of it can't be read.
bool regmon::read_value(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t value_name_addr, const std::optional<data_argument_t>& data, registry_value_t* value)
{
    if (!value->name)
        value->name = get_value_name(drakvuf, info, value_name_addr);
    if (data && !value->data)
    {
        std::string text;
        if (get_data_as_string(drakvuf, info, data->type, data->addr, data->size, &text, &value->after_nul))
            value->data = std::move(text);
    }
    return value->name && (value->data || !data);
}

void regmon::print_value(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const std::string& key, const registry_value_t& value, bool with_data, rare_t rare)
{
    if (!value.after_nul.empty())
        rare.after_nul = value.after_nul.c_str();
    const bool no_data = with_data && !value.data;
    if (!value.name || no_data)
        rare.unread = value.name ? "Value" : no_data ? "ValueName,Value" : "ValueName";
    print_registry_call_info(drakvuf, info, key.c_str(), value.name ? value.name->c_str() : UNREAD_NAME,
        value.data ? value.data->c_str() : nullptr, 0, rare);
}

/*
 * A value written, with its data, or deleted. The name and the data are in the program's memory, and
 * the kernel takes them from there after this hook did: another thread can change them in between.
 * What the kernel has taken is read where it stores it (store_value_cb), and has a record like any
 * write if it is something else. Where that could not be seen, the program's memory is read again at
 * the return: either can be what is stored then, the report and the signatures see both, and it is no
 * proof of the opposite: a program can put the first text back in time.
 */
event_response_t regmon::log_reg_value_change( drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    uint64_t key_handle, addr_t value_name_addr, const std::optional<data_argument_t>& data )
{
    auto key = get_key_path(drakvuf, info, key_handle);
    if (!key) return 0;

    registry_value_t value;
    const bool whole = read_value(drakvuf, info, value_name_addr, data, &value);
    if (whole)
        print_value(drakvuf, info, *key, value, data.has_value());

    const size_t bytes = value.data ? value.data->size() + value.after_nul.size() : 0;
    auto write = std::make_shared<value_write_t>();
    write->data = data;
    write->name = value.name;
    const bool followed_now = follow(info, !whole, bytes, [=](drakvuf_trap_info_t* now) mutable
    {
        registry_value_t then = std::move(write->taken);
        const bool name_taken = then.name.has_value(), data_taken = then.data.has_value();
        read_value(drakvuf, now, value_name_addr, data, &then);
        const bool other_name = value.name && then.name && !is_same_value_name(*value.name, *then.name);
        const bool other_data = value.data && then.data && (*value.data != *then.data || value.after_nul != then.after_nul);

        // Each takes from the other what it has not itself
        if (!value.name)
            value.name = then.name;
        else if (!then.name)
            then.name = value.name;
        if (!value.data)
        {
            value.data = then.data;
            value.after_nul = then.after_nul;
        }
        else if (!then.data)
        {
            then.data = value.data;
            then.after_nul = value.after_nul;
        }

        if (!whole)
            print_value(drakvuf, now, *key, value, data.has_value());
        if (!other_name && !other_data)
            return;

        if (!value.after_nul.empty())
            *value.data += " (after a NUL: " + value.after_nul + ")";
        rare_t rare;
        rare.name_at_entry = other_name ? value.name->c_str() : nullptr;
        rare.value_at_entry = other_data ? value.data->c_str() : nullptr;
        rare.read_from = (!other_name || name_taken) && (!other_data || data_taken) ? "kernel" : nullptr;
        print_value(drakvuf, now, *key, then, data.has_value(), rare);
    }, write);
    if (!followed_now && whole)
        this->not_compared++;
    else if (!followed_now)
        print_value(drakvuf, info, *key, value, data.has_value());
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t regmon::log_reg_key_value_entries( drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    uint64_t key_handle, addr_t value_entries_addr, uint32_t value_entries_count )
{
    /*
    typedef struct _KEY_VALUE_ENTRY {
      PUNICODE_STRING ValueName;
      ULONG           DataLength;
      ULONG           DataOffset;
      ULONG           Type;
    } KEY_VALUE_ENTRY, *PKEY_VALUE_ENTRY;
    */

    bool is32bit = (drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E);
    size_t KEY_VALUE_ENTRY_sizeof = drakvuf_get_address_width(drakvuf) + 3 * sizeof(uint32_t) + (is32bit ? 0 : 4 /*padding*/);

    bool unread = false;
    std::string value_names = join_names(value_entries_count, [&](uint32_t i, std::string* name)
    {
        auto vmi = vmi_lock_guard(drakvuf);

        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = value_entries_addr + i * KEY_VALUE_ENTRY_sizeof
        );

        addr_t value_name_addr;
        if ( VMI_FAILURE == vmi_read_addr(vmi, &ctx, &value_name_addr) )
            return false;

        auto value_name = get_value_name(drakvuf, info, value_name_addr);
        unread = unread || !value_name;
        *name = value_name.value_or(UNREAD_NAME);
        return true;
    });

    rare_t rare;
    rare.unread = unread ? "ValueName" : nullptr;
    return log_reg_impl(drakvuf, info, key_handle, value_names.c_str(), nullptr, rare);
}

// A key given another name (NtRenameKey), or its contents by a hive file
// (NtRestoreKey, NtReplaceKey): none of its values passes NtSetValueKey.
event_response_t regmon::log_reg_key_move( drakvuf_t drakvuf, drakvuf_trap_info_t* info,
    const std::optional<std::string>& key, char const* new_name, char const* file_name, char const* unread )
{
    if (!key) return 0;

    std::optional<fmt::Qstr<char const*>> new_name_opt;
    std::optional<fmt::Qstr<char const*>> file_name_opt;
    if (new_name)
        new_name_opt = fmt::Qstr(new_name);
    if (file_name)
        file_name_opt = fmt::Qstr(file_name);

    if (unread)
        fmt::print(this->m_output_format, "regmon", drakvuf, info,
            keyval("Key", fmt::Qstr(key->c_str())),
            keyval("NewName", new_name_opt),
            keyval("FileName", file_name_opt),
            keyval("Unread", fmt::Qstr(unread))
        );
    else
        fmt::print(this->m_output_format, "regmon", drakvuf, info,
            keyval("Key", fmt::Qstr(key->c_str())),
            keyval("NewName", new_name_opt),
            keyval("FileName", file_name_opt)
        );

    return 0;
}

event_response_t regmon::delete_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwDeleteKey(
      HANDLE KeyHandle
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    return log_reg_key( drakvuf, info, key_handle );
}

event_response_t regmon::set_value_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwSetValueKey(
      HANDLE          KeyHandle,
      PUNICODE_STRING ValueName,
      ULONG           TitleIndex,
      ULONG           Type,
      PVOID           Data,
      ULONG           DataSize
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t value_name_addr = drakvuf_get_function_argument(drakvuf, info, 2);
    uint32_t type = drakvuf_get_function_argument(drakvuf, info, 4);
    addr_t data_addr = drakvuf_get_function_argument(drakvuf, info, 5);
    uint32_t data_size = drakvuf_get_function_argument(drakvuf, info, 6);
    if (!this->store_value_hook)
        say_once(this->said_no_hook, "CmSetValueKey is not in this Windows' profile: a registry value that is changed during the call, "
            "and back before it returns, is not seen");
    return log_reg_value_change( drakvuf, info, key_handle, value_name_addr, data_argument_t{ type, data_addr, data_size } );
}

event_response_t regmon::store_value_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSTATUS CmSetValueKey(
      PVOID           Key,
      PUNICODE_STRING ValueName,
      ULONG           Type,
      PVOID           Data,
      ULONG           DataSize,
      ...
    );

    NtSetValueKey calls it once it has the key and has judged its arguments. It is in no documentation:
    the type and the size, which nobody can change under way, say whether the arguments are these.
    */
    auto call = find_value_write(info);
    if (!call || !call->write->data)
        return VMI_EVENT_RESPONSE_NONE;

    data_argument_t data = *call->write->data;
    if (static_cast<uint32_t>(drakvuf_get_function_argument(drakvuf, info, 3)) != data.type ||
        static_cast<uint32_t>(drakvuf_get_function_argument(drakvuf, info, 5)) != data.size)
    {
        say_once(this->said_no_copy, "CmSetValueKey has other arguments than are known: a registry value that is changed during the call, "
            "and back before it returns, is not seen");
        return VMI_EVENT_RESPONSE_NONE;
    }

    data.addr = drakvuf_get_function_argument(drakvuf, info, 4);
    take_kernel_copy(info, *call, drakvuf_get_function_argument(drakvuf, info, 2), data);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t regmon::delete_value_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwDeleteValueKey(
      HANDLE          KeyHandle,
      PUNICODE_STRING ValueName
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t value_name_addr = drakvuf_get_function_argument(drakvuf, info, 2);
    if (!this->drop_value_hook)
        say_once(this->said_no_drop_hook, "CmDeleteValueKey is not in this Windows' profile: a deleted value's name that is changed during the call, "
            "and back before it returns, is not seen");
    return log_reg_value_change( drakvuf, info, key_handle, value_name_addr, {} );
}

event_response_t regmon::drop_value_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSTATUS CmDeleteValueKey(
      PVOID           Key,
      PUNICODE_STRING ValueName,
      ...
    );

    As CmSetValueKey, but nothing else that it is given says whether the second argument is the name:
    it is once it has been the name of a call. The guest's own programs delete some ten to eighty values
    in a trace.
    */
    auto call = find_value_write(info);
    if (!call || call->write->data)
        return VMI_EVENT_RESPONSE_NONE;

    take_kernel_copy(info, *call, drakvuf_get_function_argument(drakvuf, info, 2), {});
    auto& taken = call->write->taken.name;
    if (taken && call->write->name && is_same_value_name(*call->write->name, *taken))
        this->drop_name_known = true;
    if (taken && !this->drop_name_known)
    {
        taken.reset();
        say_once(this->said_no_drop_copy, "CmDeleteValueKey has not had the name of a call yet: until then a deleted value's name that is changed "
            "during the call, and back before it returns, is not seen");
    }
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t regmon::create_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwCreateKey(
      PHANDLE            KeyHandle,
      ACCESS_MASK        DesiredAccess,
      POBJECT_ATTRIBUTES ObjectAttributes,
      ULONG              TitleIndex,
      PUNICODE_STRING    Class,
      ULONG              CreateOptions,
      PULONG             Disposition
    );
    */
    addr_t objattr_addr = drakvuf_get_function_argument(drakvuf, info, 3);
    uint32_t create_options = drakvuf_get_function_argument(drakvuf, info, 6);
    return log_reg_objattr( drakvuf, info, objattr_addr, create_options );
}

event_response_t regmon::create_key_transacted_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwCreateKeyTransacted(
      PHANDLE            KeyHandle,
      ACCESS_MASK        DesiredAccess,
      POBJECT_ATTRIBUTES ObjectAttributes,
      ULONG              TitleIndex,
      PUNICODE_STRING    Class,
      ULONG              CreateOptions,
      HANDLE             TransactionHandle,
      PULONG             Disposition
    );
    */
    addr_t objattr_addr = drakvuf_get_function_argument(drakvuf, info, 3);
    uint32_t create_options = drakvuf_get_function_argument(drakvuf, info, 6);
    return log_reg_objattr( drakvuf, info, objattr_addr, create_options );
}

event_response_t regmon::enumerate_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwEnumerateKey(
      HANDLE                KeyHandle,
      ULONG                 Index,
      KEY_INFORMATION_CLASS KeyInformationClass,
      PVOID                 KeyInformation,
      ULONG                 Length,
      PULONG                ResultLength
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    return log_reg_key( drakvuf, info, key_handle );
}

event_response_t regmon::enumerate_value_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwEnumerateValueKey(
      HANDLE                      KeyHandle,
      ULONG                       Index,
      KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass,
      PVOID                       KeyValueInformation,
      ULONG                       Length,
      PULONG                      ResultLength
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    return log_reg_key( drakvuf, info, key_handle );
}

event_response_t regmon::open_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwOpenKey(
      PHANDLE            KeyHandle,
      ACCESS_MASK        DesiredAccess,
      POBJECT_ATTRIBUTES ObjectAttributes
    );
    */
    addr_t objattr_addr = drakvuf_get_function_argument(drakvuf, info, 3);
    return log_reg_objattr( drakvuf, info, objattr_addr, 0 );
}

event_response_t regmon::open_key_ex_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwOpenKeyEx(
      PHANDLE            KeyHandle,
      ACCESS_MASK        DesiredAccess,
      POBJECT_ATTRIBUTES ObjectAttributes,
      ULONG              OpenOptions
    );
    */
    addr_t objattr_addr = drakvuf_get_function_argument(drakvuf, info, 3);
    uint32_t open_options = drakvuf_get_function_argument(drakvuf, info, 4);
    return log_reg_objattr( drakvuf, info, objattr_addr, open_options );
}

event_response_t regmon::open_key_transacted_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwOpenKeyTransacted(
      PHANDLE            KeyHandle,
      ACCESS_MASK        DesiredAccess,
      POBJECT_ATTRIBUTES ObjectAttributes,
      HANDLE             TransactionHandle
    );
    */
    addr_t objattr_addr = drakvuf_get_function_argument(drakvuf, info, 3);
    return log_reg_objattr( drakvuf, info, objattr_addr, 0 );
}

event_response_t regmon::open_key_transacted_ex_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwOpenKeyTransactedEx(
      PHANDLE            KeyHandle,
      ACCESS_MASK        DesiredAccess,
      POBJECT_ATTRIBUTES ObjectAttributes,
      ULONG              OpenOptions,
      HANDLE             TransactionHandle
    );
    */
    addr_t objattr_addr = drakvuf_get_function_argument(drakvuf, info, 3);
    uint32_t open_options = drakvuf_get_function_argument(drakvuf, info, 4);
    return log_reg_objattr( drakvuf, info, objattr_addr, open_options );
}

event_response_t regmon::query_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwQueryKey(
      HANDLE                KeyHandle,
      KEY_INFORMATION_CLASS KeyInformationClass,
      PVOID                 KeyInformation,
      ULONG                 Length,
      PULONG                ResultLength
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    return log_reg_key( drakvuf, info, key_handle );
}

event_response_t regmon::query_multiple_value_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    __kernel_entry NTSTATUS NtQueryMultipleValueKey(
      HANDLE           KeyHandle,
      PKEY_VALUE_ENTRY ValueEntries,
      ULONG            EntryCount,
      PVOID            ValueBuffer,
      PULONG           BufferLength,
      PULONG           RequiredBufferLength
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t value_entries_addr = drakvuf_get_function_argument(drakvuf, info, 2);
    // A ULONG: the upper half of the register is whatever the caller had in it
    uint32_t value_entries_count = drakvuf_get_function_argument(drakvuf, info, 3);
    return log_reg_key_value_entries( drakvuf, info, key_handle, value_entries_addr, value_entries_count );
}

event_response_t regmon::query_value_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwQueryValueKey(
      HANDLE                      KeyHandle,
      PUNICODE_STRING             ValueName,
      KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass,
      PVOID                       KeyValueInformation,
      ULONG                       Length,
      PULONG                      ResultLength
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t value_name_addr = drakvuf_get_function_argument(drakvuf, info, 2);
    return log_reg_key_value( drakvuf, info, key_handle, value_name_addr );
}

event_response_t regmon::rename_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwRenameKey(
      HANDLE          KeyHandle,
      PUNICODE_STRING NewName
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t new_name_addr = drakvuf_get_function_argument(drakvuf, info, 2);
    auto key = get_key_path(drakvuf, info, key_handle);
    if (!key) return 0;

    return now_or_at_return(info, [=](drakvuf_trap_info_t* now, bool last)
    {
        unicode_string_t* new_name_us = drakvuf_read_unicode(drakvuf, now, new_name_addr);
        if (!new_name_us && !last)
            return false;
        log_reg_key_move( drakvuf, now, key,
            new_name_us ? reinterpret_cast<char const*>(new_name_us->contents) : nullptr, nullptr,
            new_name_us ? nullptr : "NewName" );
        if (new_name_us) vmi_free_unicode_str(new_name_us);
        return true;
    });
}

event_response_t regmon::replace_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwReplaceKey(
      POBJECT_ATTRIBUTES NewFile,
      HANDLE             TargetHandle,
      POBJECT_ATTRIBUTES OldFile
    );
    */
    addr_t new_file_addr = drakvuf_get_function_argument(drakvuf, info, 1);
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 2);
    auto file = read_object_attributes(drakvuf, info, "NtReplaceKey", "NewFile", new_file_addr,
            drakvuf_get_address_width(drakvuf) == 4);
    return log_reg_key_move( drakvuf, info, get_key_path(drakvuf, info, key_handle), nullptr, file ? file->name.c_str() : nullptr );
}

event_response_t regmon::restore_key_cb( drakvuf_t drakvuf, drakvuf_trap_info_t* info )
{
    /*
    NTSYSAPI NTSTATUS ZwRestoreKey(
      HANDLE KeyHandle,
      HANDLE FileHandle,
      ULONG  Flags
    );
    */
    uint64_t key_handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t file_handle = drakvuf_get_function_argument(drakvuf, info, 2);
    char* file = drakvuf_get_filename_from_handle(drakvuf, info, file_handle);
    auto status = log_reg_key_move( drakvuf, info, get_key_path(drakvuf, info, key_handle), nullptr, file );
    g_free(file);
    return status;
}

regmon::regmon(drakvuf_t drakvuf, output_format_t output)
    : pluginex(drakvuf, output)
{
    if ( !drakvuf_get_kernel_struct_member_rva(drakvuf, "_OBJECT_ATTRIBUTES", "ObjectName", &this->objattr_name) )
        throw -1;
    if ( !drakvuf_get_kernel_struct_member_rva(drakvuf, "_OBJECT_ATTRIBUTES", "RootDirectory", &this->objattr_root) )
        throw -1;

    delete_key_hook = createSyscallHook("NtDeleteKey", &regmon::delete_key_cb);
    set_value_key_hook = createSyscallHook("NtSetValueKey", &regmon::set_value_key_cb);
    delete_value_key_hook = createSyscallHook("NtDeleteValueKey", &regmon::delete_value_key_cb);
    create_key_hook = createSyscallHook("NtCreateKey", &regmon::create_key_cb);
    create_key_transacted_hook = createSyscallHook("NtCreateKeyTransacted", &regmon::create_key_transacted_cb);
    enumerate_key_hook = createSyscallHook("NtEnumerateKey", &regmon::enumerate_key_cb);
    enumerate_value_key_hook = createSyscallHook("NtEnumerateValueKey", &regmon::enumerate_value_key_cb);
    open_key_hook = createSyscallHook("NtOpenKey", &regmon::open_key_cb);
    open_key_ex_hook = createSyscallHook("NtOpenKeyEx", &regmon::open_key_ex_cb);
    open_key_transacted_hook = createSyscallHook("NtOpenKeyTransacted", &regmon::open_key_transacted_cb);
    open_key_transacted_ex_hook = createSyscallHook("NtOpenKeyTransactedEx", &regmon::open_key_transacted_ex_cb);
    query_key_hook = createSyscallHook("NtQueryKey", &regmon::query_key_cb);
    query_multiple_value_key_hook = createSyscallHook("NtQueryMultipleValueKey", &regmon::query_multiple_value_key_cb);
    query_value_key_hook = createSyscallHook("NtQueryValueKey", &regmon::query_value_key_cb);
    rename_key_hook = createSyscallHook("NtRenameKey", &regmon::rename_key_cb);
    replace_key_hook = createSyscallHook("NtReplaceKey", &regmon::replace_key_cb);
    restore_key_hook = createSyscallHook("NtRestoreKey", &regmon::restore_key_cb);
    // Internal, so it need not be there
    store_value_hook = createSyscallHook("CmSetValueKey", &regmon::store_value_cb);
    drop_value_hook = createSyscallHook("CmDeleteValueKey", &regmon::drop_value_cb);
}
