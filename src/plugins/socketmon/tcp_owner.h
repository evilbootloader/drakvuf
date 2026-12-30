#ifndef SOCKETMON_TCP_OWNER_H
#define SOCKETMON_TCP_OWNER_H

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

/*
 * Whose a TCP connection is. Windows has the owner's _EPROCESS in the connection's block, at a place that
 * is another one in nearly every build and is in no profile: 0x208 to 0x2d8 in those that Volatility knows,
 * up to 19041. So it is found: most connects are made while the process that asks for them runs, and then
 * the owner is that one. A place that held the running process for two different ones is where the owner
 * is. The connects that count are those that Windows puts off, and that run in another process.
 */
class tcp_owner
{
public:
    static constexpr size_t FIRST = 0x180, END = 0x500, PLACES = (END - FIRST) / sizeof(uint64_t);
    // So many connects without a process in their block: it is not there
    static constexpr unsigned MAX_UNKNOWN = 32;
    using block = std::array<uint64_t, PLACES>;

    // The owner by its _EPROCESS, 0 where it is not known. `running`: the process that runs now.
    // is_process(address) says whether a process is there.
    template<typename IsProcess>
    uint64_t find(const block& values, uint64_t running, IsProcess&& is_process)
    {
        for (size_t i = 0; i < PLACES; i++)
            if (running && values[i] == running)
                places[i].add(running);

        const auto best = std::max_element(places.begin(), places.end(), [](const place& a, const place& b)
        {
            return a.score() < b.score();
        });
        const uint64_t owner = best->score() ? known(values, best - places.begin()) : guess(values, running, is_process);
        if (owner && is_process(owner))
            return owner;
        unknown += !best->score();
        return 0;
    }

    // True once
    bool given_up()
    {
        return unknown == MAX_UNKNOWN && unknown++;
    }

    // For the probe: where it is, 0 while that is not known
    size_t offset() const
    {
        const auto best = std::max_element(places.begin(), places.end(), [](const place& a, const place& b)
        {
            return a.score() < b.score();
        });
        return best->score() ? FIRST + (best - places.begin()) * sizeof(uint64_t) : 0;
    }

private:
    struct place
    {
        uint64_t first = 0;     // the process that it held when that one ran
        unsigned times = 0;
        bool another = false;   // and it held another one too

        void add(uint64_t process)
        {
            if (!first)
                first = process;
            another = another || process != first;
            times++;
        }
        unsigned score() const
        {
            return another ? times : 0;
        }
    };

    std::array<place, PLACES> places{};
    unsigned unknown = 0;

    // Nobody, where another place that was right half as often names another
    uint64_t known(const block& values, size_t best) const
    {
        for (size_t i = 0; i < PLACES; i++)
            if (places[i].score() * 2 >= places[best].score() && values[i] && values[i] != values[best])
                return 0;
        return values[best];
    }

    // Until the place is known: the running process, when the block names it and no other
    template<typename IsProcess>
    static uint64_t guess(const block& values, uint64_t running, IsProcess&& is_process)
    {
        bool named = false;
        for (const uint64_t value : values)
            if (value && value == running)
                named = true;
            else if (value && is_process(value))
                return 0;
        return named ? running : 0;
    }
};

#endif
