# libmon

Logs calls to chosen exported functions in shared objects loaded by a Linux
guest process, with their arguments and return values. It is the Linux
counterpart to `apimon`, which does the same for Windows DLLs.

```
drakvuf -r profile.json -d guest -a libmon \
        --so-hooks-list src/plugins/libmon/example/so-hooks-list-glibc-x86_64
```

## Hook list

One function per line, same grammar as apimon's `--dll-hooks-list`:

```
<so name>,<function name|hex offset>[,no-retval],<log|log+stack>[,<arg>,...]
```

The `<so name>` matches a prefix of the basename of the mapped path, so
`libc.so.6` matches `/lib/x86_64-linux-gnu/libc.so.6`, and `libssl.so` also
matches a versioned `libssl.so.3`. Matching is case-sensitive, unlike the
Windows equivalent. A pattern containing `/` matches a path suffix instead.

Each `<arg>` is `[Name:]type`. A type the printers know is decoded — `lpcstr`
reads a NUL-terminated string, `pulong`/`pulonglong` dereference a pointer,
`int` prints 32 bits — and any other name simply documents the signature while
the raw value is printed. The printers are shared with apimon:
`make_arg_printer()` in `libusermode/utils.cpp` has the list.

## Options

| Option | Effect |
| --- | --- |
| `--so-hooks-list <file>` | the hook list; without a usable one DRAKVUF does not start |
| `--libmon-no-retval` | skip return hooks: no `ReturnValue`, and calls are reported when made rather than when they return |
| `--userhook-no-addr` | suppress raw pointer values in string arguments |

`no-retval` on an individual line exempts one function, which is worth doing
for anything hot when return values are otherwise enabled.

## Events

`api_called` carries `Library`, `Caller` (the return address), `ReturnValue` and
`Arguments`, alongside the fields every plugin emits — including `Method`,
which is the function name. `hook_placed` reports each function hooked in a
process, `executable` each program seen and `hooks_added` the lines the list
gained while running. `not_tracked` says why a process was given up on, which is
the only signal available in a release build where `PRINT_DEBUG` is compiled out.
`code_writable` is a process that made hooked library code writable, once, with
the `Address`, `Length` and `Protection` it asked for: hot-patching frameworks do
that, and so does who wants to be rid of the breakpoints; no call is lost by it.
`code_written` is such code written to through the kernel: `PID` is whose it is,
`Writer` who wrote (itself, by `/proc/self/mem`, or a debugger, or an injector),
once for each pair, with the `Address` and `Length` of the first write.
`calls_dropped` counts calls that are in no other record: too many had not
returned (see Limitations).

## How it works

Windows library-call monitoring is built on PE export tables and
`NtMapViewOfSection`; neither exists here, so libmon follows glibc's
dynamic-linker rendezvous protocol, the same mechanism gdb uses.

Per process it hooks `finalize_exec` and reads `AT_BASE` from the aux vector in
`mm_struct.saved_auxv` to find ld.so. The rendezvous address is
`r_debug.r_brk`, and a breakpoint there observes every `dlopen`/`dlclose`, with
`link_map` walked at each hit to see what changed. Symbols are resolved in each
library's own `.dynsym` at the load address the linker reported, and a
breakpoint goes on the resolved address.

Both addresses that needs — `_r_debug` and `r_brk` — sit at fixed offsets from
ld.so's load address for a given ld.so build, since ASLR moves the base and not
the layout. So they are read once per build rather than once per process: at
startup from a process already running, and otherwise from the first process
seen running a build. A build is identified by the page its header is on and by hashing the 64-byte ELF header at
its load address, which keeps one build's offsets from being applied to another
(see Limitations) — see `ld_so_cache.hpp`, since getting that wrong would put a
breakpoint at a wrong offset in a page the whole guest executes.

Processes already running when libmon starts are taken up at startup rather than
waited for, since the `exec` path cannot see them. That is not an edge case: an
injected sample is one of them, because `main.cpp` runs `inject_cmd()` before
`start_plugins()`, so the sample has already `exec`'d by the time the
`finalize_exec` hook exists. Such a process needs no waiting at all — its ld.so
pages are long resident and its `r_debug` was filled in when it started — so it
is armed on the spot and its current `link_map` reported.

With the offsets known, a process is armed without reading its `r_debug` at
all, so arming no longer waits for ld.so to finish starting up. It waits only
for ld.so's first page, which ld.so reads itself — its own `e_phoff`/`e_phnum`,
through `__ehdr_start` — while setting up its link map, a couple of page faults
in. Arming that early means the startup `_dl_debug_state()` call that ends
glibc's `dl_main` is itself observed, so the initial library set arrives through
the ordinary rendezvous path rather than from a snapshot taken at whatever
moment retrying happened to succeed.

A library's extent comes from its `PT_LOAD` headers, which is what decides whether
an address lies in it — `link_map` reports where each library starts but not
where it ends. When a library is unloaded its breakpoints come out with it, since a
later `dlopen` may map something else over the same addresses.

Several points are less obvious than they look:

- `load_elf_binary` cannot be hooked. It is static in `fs/binfmt_elf.c` and
  the address a profile gives for it is not where the kernel executes.
- The VMA list cannot be relied on. Linux 6.1 replaced `mm_struct.mmap` and
  `vm_area_struct.vm_next` with a maple tree, so anything that looks up a
  library by name silently finds nothing on a newer kernel. Where the list
  exists it is used to check that a hook lies in its library's file and to find
  pages in the page cache.
- `_dl_debug_state` cannot be resolved. glibc marks it `rtld_hidden`, so it is
  absent from ld.so's `.dynsym`; `r_brk` is the supported way to find it.
- A breakpoint needs its page resident. At exec nothing is, and a function the
  process has never called never becomes so, which is why hooks are deferred
  and retried rather than failing. A page the target has not touched can still
  be reached if any other process has: library text is file-backed and shared,
  so the frame is found through that process and breakpointed by physical
  address. The rendezvous breakpoint goes in this way too — it has to, since
  the page holding `_dl_debug_state` is one the target faults in by making the
  very call we are trying to be in place for.
- The breakpoint is in a page shared by every process mapping the library, so
  it fires for processes that were never hooked. Events are filtered by pid.
  That is not a consequence of expressing it as a physical address: `LOOKUP_PID`
  resolves the VA once when the trap goes in and injects a physical trap too, it
  does not filter per hit. So the rendezvous breakpoint is one trap per ld.so
  frame shared by every process using it, not one per process — otherwise each
  `dlopen` anywhere in the guest would be multiplied by the number of processes
  tracked.

- A call whose return is not seen has a record all the same, with `ReturnValue`
  `null`, the time it was made, and without what it was to fill in: one that was
  left (an exception, another stack), one in progress when its process ended or
  the trace did, and an `exec` that succeeded. The memory of a process that ran
  another program is gone by then, so an `exec`'s arguments are printed when it
  is entered; of another thread's call there is the address of a string alone.

## Limitations

- What is kept of the guest is bounded, since `link_map`, the number of forks and
  whether a call returns are the guest's to choose. A name in `link_map` that
  does not end within `PATH_MAX` is passed over; a process whose names come to
  more than 256 KiB is not followed further, and neither is one more once all
  processes' lists take 64 MiB (`link_map.hpp`, `dl_rendezvous.cpp`). A process
  has at most 2048 hooks and all together 262144 (`libmon.cpp`). The path of an
  executable is kept once for all that run it, up to 64 KiB of one and 64 MiB of
  all; a process past that has no hooks of its own (`module_map.hpp`). 65536 calls
  can be waiting for their return, with 64 MiB of printed arguments
  (`return_tracker.h`, shared with apimon); past that the oldest are reported
  without it. The other limits say so in a `not_tracked` record. A forked child shares its parent's list until one of
  them loads a library.
- The breakpoints are on the page cache's pages, and a process that writes to a
  library's code has a copy of the page from then on, without them. When a
  process makes hooked code writable there is a record of it (`code_writable`),
  and until it takes the right away again every page fault of the guest is looked
  at (`handle_mm_fault`): when the one that copied a hooked page returns, before
  the write is done, the hooks of that page are placed on the copy, with another
  `hook_placed` each. The rendezvous breakpoint in ld.so moves in the same way.
  A write that needs no `mprotect` (`/proc/PID/mem`, `ptrace`) is made in the
  kernel's `__access_remote_vm`, where a breakpoint waits for the ones to hooked
  code; every other call of it is a read (`ps`, a debugger) and costs one trap.
  Not covered: memory that a process maps over the library (`MAP_FIXED`,
  `mremap`) and never gives to `mprotect`. Without `handle_mm_fault` in
  the kernel profile `code_writable` is a `not_tracked` too, and the hooks follow
  at the next `mprotect` and, at most every 100 ms, at calls of others.
- glibc and x86-64 only. musl's linker is not handled, and 32-bit `r_debug`
  and `link_map` layouts differ.
- Statically linked binaries have no interpreter, so no `link_map` to observe:
  only offset hooks in the program itself work there.
- Every dynamic process on the guest is tracked, not just the sample, because
  there is nothing to filter on — `link_map` gives paths, not provenance. A
  breakpoint is one per physical frame however many processes share it, so this
  costs no extra VM exits.
- The first process of each ld.so build still waits out ld.so, since there is
  nothing to copy offsets from. On an ordinary guest that is once per run, and
  only if startup found no process already running that build.
- An ld.so is known by its ELF header and by the page of the page cache that
  holds it, so an interpreter that copies the real one's header has a layout of
  its own. A process armed from a known layout still checks its own
  `r_debug.r_brk` against it on the first hit and, on a mismatch, drops the
  layout and starts over. That the rendezvous lies in the interpreter's own file
  is asked of the kernel's VMA list, so not on Linux 6.1 and later.
- A hook on a function whose page no *monitored* process has touched, and that
  the page cache does not hold, is not placed until one does; it then lands in
  all of them at once. On Linux 6.1 and later the page cache cannot be asked.
  Faulting the
  page in deliberately would work, but kills the monitored process: the
  injection derails DRAKVUF's breakpoint resume.
- When a name has several versions, the default one is chosen via
  `.gnu.version`. Symbols reached only through a relocation are not resolved.
