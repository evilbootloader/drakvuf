#ifndef SYSCALLS_MODULE_CACHE_H
#define SYSCALLS_MODULE_CACHE_H

#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include <libvmi/libvmi.h>

namespace syscalls_ns
{

struct syscalls_module
{
    std::string name;
    addr_t base;
    size_t size;
    // Windows: the base of a second mapping of a system DLL, 0 for Windows' own (resolve_module)
    addr_t copy = 0;
};

/*
 * The modules that addresses were found in, by process. A process has some hundred, but one can map
 * a file again and again and make a syscall that seems to come from every mapping. It only spares
 * looking them up again, so when it is full it is started over.
 */
class module_cache
{
public:
    static constexpr size_t MAX_BYTES = 16ULL << 20;
    static constexpr size_t MAX_PER_PROCESS = 4096;

    std::optional<syscalls_module> find(vmi_pid_t pid, addr_t addr) const
    {
        if (auto process = processes.find(pid); process != processes.end())
            for (const auto& module : process->second.modules)
                if (addr >= module.base && addr < module.base + module.size)
                    return module;
        return {};
    }

    void add(vmi_pid_t pid, syscalls_module module)
    {
        const size_t more = sizeof(module) + module.name.size();
        if (processes[pid].modules.size() >= MAX_PER_PROCESS || processes[pid].bytes + more > MAX_BYTES / 2)
            forget(pid);
        if (bytes + more > MAX_BYTES)
        {
            // Not the process's own: the kernel's are added one after the other before one is looked for
            process_modules own = std::move(processes[pid]);
            processes.clear();
            bytes = own.bytes;
            processes[pid] = std::move(own);
        }

        auto& process = processes[pid];
        process.modules.push_back(std::move(module));
        process.bytes += more;
        bytes += more;
    }

    // The module at `addr`, in one process or in all: it has been unmapped
    void forget_at(std::optional<vmi_pid_t> pid, addr_t addr)
    {
        for (auto& [owner, process] : processes)
        {
            if (pid && *pid != owner)
                continue;
            auto& modules = process.modules;
            for (size_t i = 0; i < modules.size();)
            {
                if (addr < modules[i].base || addr >= modules[i].base + modules[i].size)
                {
                    ++i;
                    continue;
                }
                const size_t less = sizeof(modules[i]) + modules[i].name.size();
                process.bytes -= less;
                bytes -= less;
                modules.erase(modules.begin() + i);
            }
        }
    }

    void forget(vmi_pid_t pid)
    {
        if (auto process = processes.find(pid); process != processes.end())
        {
            bytes -= process->second.bytes;
            processes.erase(process);
        }
    }

    size_t held() const
    {
        return bytes;
    }

private:
    struct process_modules
    {
        std::vector<syscalls_module> modules;
        size_t bytes = 0;
    };
    std::unordered_map<vmi_pid_t, process_modules> processes;
    size_t bytes = 0;
};

} // namespace syscalls_ns

#endif
