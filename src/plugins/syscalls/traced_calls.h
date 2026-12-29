#ifndef SYSCALLS_TRACED_CALLS_H
#define SYSCALLS_TRACED_CALLS_H

#include <array>
#include <cstdint>
#include <optional>
#include <unordered_map>

#include <libvmi/libvmi.h>

namespace syscalls_ns
{

/*
 * Linux: the calls in progress while some program uses ptrace. A call is printed as it comes in, and
 * the kernel takes its number and arguments from the thread's saved registers only after it has
 * stopped the thread for who traces it, who can write other ones there. So a program that traces
 * another has it make any call under the name of a harmless one. The tracer's own call, the one that
 * writes the registers, is followed to its return, where they are compared with what was printed.
 */

// What a call is, as the kernel reads it from the saved registers
struct call_registers
{
    uint64_t number = 0;                // orig_ax
    uint64_t result = 0;                // ax: -ENOSYS until the call has been made
    std::array<uint64_t, 6> args{};

    bool same_call(const call_registers& other) const
    {
        return static_cast<uint32_t>(number) == static_cast<uint32_t>(other.number) && args == other.args;
    }
};

struct traced_call
{
    addr_t task = 0;
    addr_t pt_regs = 0;
    addr_t cr3 = 0;
    addr_t rsp = 0;                     // at the entry of the dispatcher, which its return is matched by
    addr_t ret_addr = 0;
    call_registers registers;
};

// The ptrace requests that write the registers a call is read from: PTRACE_POKEUSER, PTRACE_SETREGS,
// PTRACE_SETREGSET and PTRACE_SET_SYSCALL_INFO. Also when they fail: each can have written some.
inline bool sets_registers(uint64_t request)
{
    return request == 6 || request == 13 || request == 0x4205 || request == 0x4212;
}

class traced_calls
{
public:
    // Threads: a guest has some thousand, and a call that never returns (exit) stays until its
    // number is used again
    static constexpr size_t MAX = 65536;

    // False when there were too many and it was started over
    bool enter(uint32_t tid, const traced_call& call)
    {
        const bool room = calls.size() < MAX || calls.count(tid);
        if (!room)
            calls.clear();
        calls[tid] = call;
        return room;
    }

    void leave(uint32_t tid)
    {
        calls.erase(tid);
    }

    /*
     * Before the tracer's call: `now` are the thread's registers. Only the kernel, making the call,
     * and a tracer write its result, and what a tracer wrote is known (written). So another result
     * than the last is a call that has been made, whose registers say nothing of it any more: they
     * are put back as they were by a tracer that hides itself from the program, for one.
     */
    void about_to_write(uint32_t tid, const call_registers& now)
    {
        if (auto it = calls.find(tid); it != calls.end() && it->second.registers.result != now.result)
            calls.erase(it);
    }

    // After it: the call as it was, when it is another now
    std::optional<call_registers> written(uint32_t tid, const call_registers& now)
    {
        auto it = calls.find(tid);
        if (it == calls.end())
            return {};
        const call_registers before = it->second.registers;
        it->second.registers = now;
        if (before.same_call(now))
            return {};
        return before;
    }

    std::optional<traced_call> find(uint32_t tid) const
    {
        if (auto it = calls.find(tid); it != calls.end())
            return it->second;
        return {};
    }

private:
    std::unordered_map<uint32_t, traced_call> calls;
};

} // namespace syscalls_ns

#endif
