#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <utility>

#include "plugins/output_format.h"

namespace libhook
{
class ReturnHook;
}

/*
 * The return hooks of calls in progress, by make_hook_id. A call's hook goes
 * when the call returns, and a call need not return: a kernel module can enter
 * the hooked function again and again, each time from another place, and jump
 * away. Every one of them left a breakpoint and what was read of the call until
 * the trace ended, in Dom0's memory. So they have a limit, past which the
 * oldest quarter is dropped, and the record of it says how many.
 *
 * A thread is in one such call at a time, seldom in two, and the desktop of the
 * Ubuntu guest has some hundreds of threads.
 */
template<typename Hook = libhook::ReturnHook>
class return_hooks
{
public:
    using id_t = std::pair<uint64_t, uint64_t>;

    static constexpr size_t max_pending = 4096;

    // Says how many calls it dropped to make room
    size_t add(const id_t& id, std::unique_ptr<Hook> hook)
    {
        erase(id);

        size_t dropped = 0;
        if (hooks.size() >= max_pending)
        {
            for (; hooks.size() > max_pending / 4 * 3; ++dropped)
            {
                hooks.erase(order.begin()->second);
                order.erase(order.begin());
            }
        }

        order.emplace(next, id);
        hooks.emplace(id, entry{ next++, std::move(hook) });
        return dropped;
    }

    void erase(const id_t& id)
    {
        auto it = hooks.find(id);
        if (it == hooks.end())
            return;
        order.erase(it->second.number);
        hooks.erase(it);
    }

    size_t size() const
    {
        return hooks.size();
    }

private:
    struct entry
    {
        uint64_t number;        // in the order they were entered
        std::unique_ptr<Hook> hook;
    };

    std::map<id_t, entry> hooks;
    std::map<uint64_t, id_t> order;
    uint64_t next = 0;
};

// These calls are in no other record of the plugin
inline void print_calls_dropped(output_format_t format, const char* plugin_name, drakvuf_t drakvuf, size_t calls)
{
    if (calls)
        fmt::print(format, plugin_name, drakvuf, nullptr,
            keyval("Event", fmt::Rstr("calls_dropped")),
            keyval("Calls", fmt::Nval(calls)),
            keyval("Reason", fmt::Qstr("too many calls have not returned: the oldest are not reported"))
        );
}
