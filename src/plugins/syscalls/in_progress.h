#ifndef SYSCALLS_IN_PROGRESS_H
#define SYSCALLS_IN_PROGRESS_H

#include <cstdint>
#include <unordered_map>
#include <vector>

#include <libvmi/libvmi.h>

namespace syscalls_ns
{

/*
 * What another thread does while a system call is on its way. A call is seen as it comes in, before
 * the kernel does anything, and in a trace without returns nothing says when it is done but the next
 * call of the same thread: until then it counts as in progress.
 */

/*
 * The memory that calls in progress unmap. What was mapped there is still there to be found by a
 * call that another thread makes meanwhile, and is not to be remembered as what is there.
 */
class unmaps_in_progress
{
public:
    // Threads: a guest has some thousand. With more nothing is remembered any more, which costs
    // time and hides nothing.
    static constexpr size_t MAX = 65536;

    // In an address space, from `start` to before `end`
    struct range
    {
        addr_t space;
        addr_t start;
        addr_t end;
    };

    void begin(uint32_t tid, const range& what)
    {
        ++begun_;
        if (threads.size() < MAX || threads.count(tid))
            threads[tid].push_back(what);
        else
            too_many = true;
    }

    // The thread makes another call: what the one before it unmapped
    std::vector<range> end(uint32_t tid)
    {
        std::vector<range> done;
        if (threads.empty())
            return done;
        if (auto it = threads.find(tid); it != threads.end())
        {
            done = std::move(it->second);
            threads.erase(it);
        }
        return done;
    }

    // Counts the unmaps: to be asked before a lookup, for may_keep after it
    uint64_t begun() const
    {
        return begun_;
    }

    // Whether what was found at `where` may be remembered: no unmap has begun since, and none that
    // began before is in progress there
    bool may_keep(uint64_t begun_before, const range& where) const
    {
        if (too_many || begun_before != begun_)
            return false;
        for (const auto& [tid, ranges] : threads)
            for (const auto& r : ranges)
                if (r.space == where.space && r.start < where.end && where.start < r.end)
                    return false;
        return true;
    }

private:
    std::unordered_map<uint32_t, std::vector<range>> threads;
    uint64_t begun_ = 0;
    bool too_many = false;
};

} // namespace syscalls_ns

#endif
