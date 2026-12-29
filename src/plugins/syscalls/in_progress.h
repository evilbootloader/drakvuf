#ifndef SYSCALLS_IN_PROGRESS_H
#define SYSCALLS_IN_PROGRESS_H

#include <cstdint>
#include <iterator>
#include <optional>
#include <unordered_map>
#include <utility>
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

/*
 * Windows: the calls in progress that were printed with what their handle is open on, and the
 * handles being closed. The kernel looks the handle up after it was read here, so another thread
 * that closes it and opens something else under its number has the call act on that. A number is
 * given out again only when it was closed, and that is a call too.
 *
 * `Call` is what is needed to print one again. Each is told of once.
 */
template<class Call>
class handles_in_progress
{
public:
    static constexpr size_t MAX = 65536;        // threads, as above

    // The thread makes another call
    void next_call(uint32_t tid)
    {
        if (!used.empty())
            used.erase(tid);
        if (!closed.empty())
            closed.erase(tid);
    }

    // Before the handle is read: one closed from here on is known
    void enter(uint32_t tid, vmi_pid_t pid, addr_t handle)
    {
        user call{ { pid, entry_of(handle) }, 0, {} };
        for (const auto& [closer, which] : closed)
            if (which == call.which)
                call.closed_by = closer;
        used[tid] = std::move(call);
    }

    // Nothing was read under it: the call was printed as one whose target is not known
    void leave(uint32_t tid)
    {
        used.erase(tid);
    }

    bool entered(uint32_t tid) const
    {
        return !used.empty() && used.count(tid);
    }

    // After the call was printed: the thread that has been closing its handle since, 0 for none
    uint32_t printed(uint32_t tid, const Call& call)
    {
        auto it = used.find(tid);
        if (it == used.end())
            return 0;
        const uint32_t closed_by = it->second.closed_by;
        if (closed_by)
            used.erase(it);
        else
            it->second.call = call;
        return closed_by;
    }

    // Thread `tid` closes a handle of process `pid`: the calls that were printed with it
    std::vector<Call> close(uint32_t tid, vmi_pid_t pid, addr_t handle)
    {
        const which_handle which{ pid, entry_of(handle) };
        closed[tid] = which;

        std::vector<Call> out;
        for (auto it = used.begin(); it != used.end();)
        {
            if (it->second.which != which)
                ++it;
            else if (it->second.call)
            {
                out.push_back(std::move(*it->second.call));
                it = used.erase(it);
            }
            else
            {
                it->second.closed_by = tid;
                ++it;
            }
        }
        return out;
    }

    void forget_process(vmi_pid_t pid)
    {
        for (auto it = used.begin(); it != used.end();)
            it = it->second.which.first == pid ? used.erase(it) : std::next(it);
        for (auto it = closed.begin(); it != closed.end();)
            it = it->second.first == pid ? closed.erase(it) : std::next(it);
    }

    // Whether there were too many, and it was started over
    bool started_over()
    {
        if (used.size() < MAX && closed.size() < MAX)
            return false;
        used.clear();
        closed.clear();
        return true;
    }

private:
    using which_handle = std::pair<vmi_pid_t, addr_t>;
    struct user
    {
        which_handle which;
        uint32_t closed_by = 0;
        std::optional<Call> call;
    };

    // The low two bits of a handle are the program's own
    static addr_t entry_of(addr_t handle)
    {
        return handle & ~static_cast<addr_t>(3);
    }

    std::unordered_map<uint32_t, user> used;
    std::unordered_map<uint32_t, which_handle> closed;
};

} // namespace syscalls_ns

#endif
