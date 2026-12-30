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

#ifndef FILEEXTRACTOR_LINUX_H
#define FILEEXTRACTOR_LINUX_H

#include "plugins/plugins_ex.h"
#include "helpers/exclude_matcher.h"
#include "helpers/linux_tracer_stop.h"
#include "helpers/return_tracker.h"
#include "private.h"
#include "linux_copy.h"

#include <map>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <string>
#include <vector>
#include <fstream>

class linux_fileextractor : public pluginex
{
public:
    linux_fileextractor(drakvuf_t drakvuf, const fileextractor_config* config, output_format_t output);
    linux_fileextractor(const linux_fileextractor&) = delete;
    linux_fileextractor& operator=(const linux_fileextractor&) = delete;
    ~linux_fileextractor() = default;

    virtual bool stop_impl() override;

private:
    /* Configuration */
    const char* dump_folder;
    uint64_t extract_size;
    /* --fileextractor-exclude-list: regexps of file names not to extract */
    const exclude_matcher exclude;

    /* Sequence number for unique file naming */
    int sequence_number{0};

    /* pt_regs offsets for reading syscall arguments
     * Prefixed with FE_ to avoid conflict with filetracer_ns definitions */
    enum
    {
        FE_PT_REGS_R15,
        FE_PT_REGS_R14,
        FE_PT_REGS_R13,
        FE_PT_REGS_R12,
        FE_PT_REGS_RBP,
        FE_PT_REGS_RBX,
        FE_PT_REGS_R11,
        FE_PT_REGS_R10,
        FE_PT_REGS_R9,
        FE_PT_REGS_R8,
        FE_PT_REGS_RAX,
        FE_PT_REGS_RCX,
        FE_PT_REGS_RDX,
        FE_PT_REGS_RSI,
        FE_PT_REGS_RDI,
        FE_PT_REGS_ORIG_RAX,
        FE_PT_REGS_RIP,
        __FE_PT_REGS_REQUIRED, // GPRs above this point are required
        FE_PT_REGS_CS = __FE_PT_REGS_REQUIRED,
        FE_PT_REGS_EFLAGS,
        FE_PT_REGS_RSP,
        FE_PT_REGS_SS,
        __FE_PT_REGS_MAX
    };

    std::array<size_t, __FE_PT_REGS_MAX> regs;

    /* Linux struct offsets for fd-to-filename resolution */
    enum
    {
        FE_LINUX_TASK_STRUCT_FILES,
        FE_LINUX_FILES_STRUCT_FDT,
        FE_LINUX_FDTABLE_FD,
        FE_LINUX_FDTABLE_MAX_FDS,
        FE_LINUX_FILE_F_PATH,
        FE_LINUX_PATH_DENTRY,
        __FE_LINUX_OFFSET_MAX
    };

    std::array<size_t, __FE_LINUX_OFFSET_MAX> offsets;

    /* file.f_inode and inode.i_mode, for the type of what a descriptor is.
     * Looked up one by one: i_mode is at offset 0, which the array lookup
     * above does not tell from a member the profile lacks. */
    addr_t file_f_inode{0};
    addr_t inode_i_mode{0};
    bool has_inode_mode{false};
    addr_t inode_i_generation{0};
    bool has_inode_generation{false};

    /* Where a write goes: file.f_pos and f_flags, inode.i_size */
    addr_t file_f_pos{0};
    addr_t file_f_flags{0};
    addr_t inode_i_size{0};
    bool has_positions{false};
    addr_t file_f_mode{0};
    bool has_file_mode{false};

    /* task_struct.ioac.wchar: the bytes the thread has written with system
     * calls, as the kernel counts them */
    addr_t task_written{0};

    /* What a descriptor is open on. Its number does not say: dup2, close_range
     * and an exec leave it to another file without a close. Nor do the two
     * addresses, which the kernel gives out again: a new inode has another
     * generation. */
    struct open_file_t
    {
        addr_t file{0};     /* struct file, 0 when it could not be looked up */
        addr_t inode{0};
        uint32_t generation{0};

        bool operator==(const open_file_t& other) const
        {
            return file == other.file && inode == other.inode && generation == other.generation;
        }
    };

    /* Track files being written: key = (pid, fd), value = file info */
    struct file_info_t
    {
        open_file_t opened;
        bool regular{false};
        std::string filename;
        std::string dump_path;
        /* Where in the file the copy begins, and how far from there the
         * furthest byte any write reached */
        uint64_t base{0};
        uint64_t size{0};
        int sequence_num{0};
        bool is_new{true};
        /* Named by the exclude list: its writes are dropped. */
        bool excluded{false};
        /* What was said of it, each once: SAID_* */
        unsigned said{0};

        size_t name_bytes() const
        {
            return filename.size() + dump_path.size();
        }
    };

    enum
    {
        SAID_FILE_LIMIT = 1,
        SAID_HOLE = 2,
        SAID_REWRITTEN = 4,
        SAID_MISSING = 8,
        SAID_MOVED = 16,
        SAID_NOT_STORED = 32,
        SAID_NOT_RETURNED = 64,
        /* Ways to write that are not followed */
        WAY_SENDFILE = 128,
        WAY_SPLICE = 256,
        WAY_COPY_FILE_RANGE = 512,
        WAY_MAPPING = 1024,
        SAID_CHANGED = 2048,
    };
    /* Of pwritev2's flags */
    static constexpr uint64_t RWF_APPEND = 0x10, RWF_NOAPPEND = 0x20;

    std::map<std::pair<uint64_t, int>, std::shared_ptr<file_info_t>> tracked_files;
    followed_files followed;    /* what they are, against the limits */

    /* A write from its call to its return: what it did is known there. It
     * keeps its file, whose descriptor another thread can close meanwhile. */
    struct pending_write_t
    {
        std::shared_ptr<file_info_t> file;
        std::vector<std::pair<addr_t, uint64_t>> parts;     /* what it writes: address, size */
        addr_t iovec{0};                /* where the parts of a vectored one are listed */
        uint64_t iovcnt{0};
        bool is_32bit{false};           /* and the size of an entry there */
        unsigned way{0};                /* WAY_*, without bytes of its own */
        std::string source;             /* and the file those come from */
        uint64_t count{0};              /* as asked for */
        std::vector<uint8_t> data;      /* its beginning, as far as it was there at the call */
        uint64_t at{0};                 /* where in the file, as far as the call says */
        bool placed{false};             /* and it is there: nobody else moved the position */
        bool positioned{false};         /* the call says where (pwrite64) */
        uint64_t rwf{0};
        bool appends{false};            /* at the file's end, whatever the call says (O_APPEND) */
        uint64_t size_before{0};        /* of the file */
        uint64_t written_before{0};     /* by the thread (task_written) */
        addr_t result_va{0};            /* 0: in rax */
        /* Of the call, for the records */
        const char* method{nullptr};
        uint64_t event_uid{0};
        proc_data_t process{};          /* without its name */
        std::string process_name;
    };
    /* Where a write left other bytes in the file than were read from the
     * process, and the first of both */
    struct changed_bytes_t
    {
        uint64_t at{0};
        std::vector<uint8_t> read, in_file;
    };

    using thread_t = std::pair<uint64_t, uint64_t>;     /* pid, tid */
    std::map<thread_t, pending_write_t> in_flight;      /* a thread makes one call at a time */
    followed_files in_flight_files;
    uint64_t in_flight_bytes{0};

    /* The return itself, by a breakpoint the calls share with sysret. Empty
     * where nothing else has one there (--disable-sysret), or where the
     * profile lacks the count: a write is then taken to do what it asks for. */
    struct write_return_t
    {
        size_t heap_bytes() const
        {
            return 0;
        }
    };
    std::unique_ptr<return_tracker<write_return_t>> returns;

    /* A call that a tracer made another one of before the kernel makes it */
    std::unique_ptr<linux_tracer_stops> tracer_stops;
    std::unique_ptr<libhook::SyscallHook> tracer_stop_hook;
    event_response_t tracer_stop_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    bool stopped{false};
    bool ending{false};     /* in stop_impl: there is no thread to ask anything of */

    copy_budget budget;
    bool total_capped{false};

    /* Descriptors of pipes, sockets and the like, skipped without resolving
     * their path on every write, as long as they are open on the same */
    std::map<std::pair<uint64_t, int>, open_file_t> ignored_fds;

    /* The syscall hook runs on several vCPU threads at once, the writes it
     * handles take this for the state above and the dump files */
    std::mutex write_mtx;

    /* Hooks */
    std::unique_ptr<libhook::SyscallHook> syscall_hook;
    /* The same for 32-bit processes, which do not go through do_syscall_64 */
    std::unique_ptr<libhook::SyscallHook> compat_syscall_hook;
    std::unique_ptr<libhook::SyscallHook> exit_hook;

    /* Callbacks */
    event_response_t syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t compat_syscall_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t acct_collect_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    /* What both do with a close or a write: `nr` an x86-64 number, `args` in its order,
     * `is_32bit` the layout of what they point to */
    void handle_syscall(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t nr, const uint64_t args[6],
        addr_t pt_regs_addr, bool is_32bit);

    /* All with write_mtx held */
    std::shared_ptr<file_info_t> follow_descriptor(drakvuf_t drakvuf, drakvuf_trap_info_t* info, int fd);
    void begin_copy(file_info_t& file);
    bool begin_write(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t&& write);
    bool begin_bytes(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t& write);
    bool read_parts(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t& write);
    bool can_write(drakvuf_t drakvuf, const open_file_t& opened, uint64_t prot);
    void say_way(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t& write);
    void say_missing(drakvuf_t drakvuf, drakvuf_trap_info_t* info, file_info_t& file);
    void end_write(drakvuf_t drakvuf, drakvuf_trap_info_t* info, bool returned);
    void store_write(drakvuf_t drakvuf, drakvuf_trap_info_t* info, pending_write_t& write, uint64_t made);
    bool store_bytes(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const pending_write_t& write,
        uint64_t at, uint64_t count, uint64_t size_before, unsigned* found, changed_bytes_t* changed);
    bool take_from_file(drakvuf_t drakvuf, const file_info_t& file, uint64_t at, const uint8_t* bytes, size_t n,
        std::vector<uint8_t>& in_file, changed_bytes_t* changed);

    /* Syscall argument extraction */
    bool get_pt_regs_and_nr(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t* pt_regs_addr, uint64_t* nr);
    bool read_pt_regs_arg(drakvuf_t drakvuf, addr_t pt_regs_addr, int arg_index, uint64_t* value);

    /* File operations */
    addr_t get_file_from_fd(drakvuf_t drakvuf, drakvuf_trap_info_t* info, int fd);
    open_file_t get_open_file(drakvuf_t drakvuf, drakvuf_trap_info_t* info, int fd);
    std::string get_filename(drakvuf_t drakvuf, addr_t file_struct);
    bool get_file_mode(drakvuf_t drakvuf, addr_t file_struct, uint16_t* mode);
    bool read_position(drakvuf_t drakvuf, const open_file_t& opened, uint64_t* position, uint32_t* flags, uint64_t* size);
    bool read_written(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t* written);
    size_t read_user_buffer(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t user_addr, size_t size, uint8_t* buffer);
    std::string sanitize_filename(const std::string& filename);
    std::string make_dump_filename(const std::string& original_name, int seq_num);

    /* Output */
    void print_extraction_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info,
        const std::string& filename, uint64_t size,
        const std::string& dump_path, const char* reason, uint64_t base = 0, const changed_bytes_t* changed = nullptr);
    void print_extraction_failure(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const std::string& filename, const char* message,
        const std::string& source = "");
    void print_extraction_exclusion(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const std::string& filename);
};

#endif // FILEEXTRACTOR_LINUX_H
