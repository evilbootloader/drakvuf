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

#ifndef FILEDELETE_PRIVATE_H
#define FILEDELETE_PRIVATE_H

#include <algorithm>
#include <cstring>
#include <map>
#include <optional>
#include <vector>

#include "../plugin_utils.h"

/*
 * Caps in bytes, on the copies' sizes and not on the blocks they take: a guest
 * can go on writing for ever, and it can give a file a size of terabytes that
 * holds nothing, which is then hashed. The per-trace cap is the operator's
 * number, above what postprocessing packs and uploads
 * (plugin_base.ExtractedConfigSection.max_total_extracted_size).
 */
static constexpr uint64_t MAX_FILE_BYTES = 128ULL << 20;
static constexpr uint64_t MAX_TOTAL_BYTES = 4096ULL << 20;
// What the copies of a trace span without holding it: a file's end set past
// its data costs a sample nothing, and must not use up the room for the files
// it does write.
static constexpr uint64_t MAX_HOLE_BYTES = 1024ULL << 20;

/*
 * The open files that are followed for what is written to them. A whole guest has some hundred
 * at once: a file counts once it is written to, or opened to append, to delete or to map it for
 * writing, and until it is closed. A program can leave as many open as it likes, each with a name
 * of up to 64 KiB, so both have a limit.
 */
static constexpr size_t MAX_FOLLOWED_FILES = 16384;
static constexpr size_t MAX_FOLLOWED_NAME_BYTES = 64ULL << 20;

struct followed_files
{
    size_t count = 0;
    size_t name_bytes = 0;

    void add(size_t name)
    {
        count++;
        name_bytes += name;
    }

    void remove(size_t name)
    {
        count--;
        name_bytes -= name;
    }

    // Whether there is no room for one more with a name of this length
    bool full(size_t name) const
    {
        return count >= MAX_FOLLOWED_FILES || name_bytes + name > MAX_FOLLOWED_NAME_BYTES;
    }

    // Whether some must still go once it was full: down to three quarters, so that it is rare
    bool crowded() const
    {
        return count > MAX_FOLLOWED_FILES / 4 * 3 || name_bytes > MAX_FOLLOWED_NAME_BYTES / 4 * 3;
    }
};

struct fileextractor_config
{
    uint32_t timeout;
    const char* dump_folder;
    uint64_t hash_size;
    uint64_t extract_size;
    const char* exclude_file;
    bool disable_sysret;    // Linux: no breakpoint where system calls return, which every one of them would hit
};

namespace fileextractor_ns
{
#define FILE_DISPOSITION_INFORMATION 13
#define FILE_DISPOSITION_INFORMATION_EX 64
#define FILE_ALLOCATION_INFORMATION 19
#define FILE_END_OF_FILE_INFORMATION 20
#define FILE_DELETE_ON_CLOSE 0x1000
#define FILE_WRITE_DATA 2
#define FILE_APPEND_DATA 4
#define GENERIC_ALL 0x10000000
#define GENERIC_WRITE 0x40000000
#define WRITE_ACCESS ( FILE_WRITE_DATA | GENERIC_ALL | GENERIC_WRITE )
#define FILE_WRITE_TO_END_OF_FILE 0xffffffff
#define FILE_USE_FILE_POINTER_POSITION 0xfffffffe
#define PAGE_READWRITE 0x04
#define PAGE_EXECUTE_READWRITE 0x40
#define SEC_IMAGE 0x1000000

enum file_disposition_information_ex_flags : uint32_t
{
    FILE_DISPOSITION_DELETE = 0x00000001,
    FILE_DISPOSITION_POSIX_SEMANTICS = 0x00000002,
    FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK = 0x00000004,
    FILE_DISPOSITION_ON_CLOSE = 0x00000008,
    FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE = 0x00000010,
};

using handle_t = uint64_t;

enum offset
{
    FILE_OBJECT_TYPE,
    FILE_OBJECT_FLAGS,
    FILE_OBJECT_FILENAME,
    FILE_OBJECT_SECTIONOBJECTPOINTER,
    FILE_OBJECT_CURRENTBYTEOFFSET,
    FILE_OBJECT_DEVICEOBJECT,
    DEVICE_OBJECT_DEVICETYPE,
    SECTIONOBJECTPOINTER_DATASECTIONOBJECT,
    SECTIONOBJECTPOINTER_SHAREDCACHEMAP,
    SECTIONOBJECTPOINTER_IMAGESECTIONOBJECT,
    CONTROL_AREA_SEGMENT,
    SEGMENT_CONTROLAREA,
    SEGMENT_SIZEOFSEGMENT,
    SEGMENT_TOTALNUMBEROFPTES,
    SUBSECTION_NEXTSUBSECTION,
    SUBSECTION_SUBSECTIONBASE,
    SUBSECTION_PTESINSUBSECTION,
    SUBSECTION_CONTROLAREA,
    SUBSECTION_STARTINGSECTOR,
    OBJECT_HEADER_BODY,
    OBJECT_HEADER_HANDLE_COUNT,
    __OFFSET_MAX
};

enum file_object_flags
{
    FO_FILE_OPEN                    = 0x00000001,
    FO_SYNCHRONOUS_IO               = 0x00000002,
    FO_ALERTABLE_IO                 = 0x00000004,
    FO_NO_INTERMEDIATE_BUFFERING    = 0x00000008,
    FO_WRITE_THROUGH                = 0x00000010,
    FO_SEQUENTIAL_ONLY              = 0x00000020,
    FO_CACHE_SUPPORTED              = 0x00000040,
    FO_NAMED_PIPE                   = 0x00000080,
    FO_STREAM_FILE                  = 0x00000100,
    FO_MAILSLOT                     = 0x00000200,
    FO_GENERATE_AUDIT_ON_CLOSE      = 0x00000400,
    FO_DIRECT_DEVICE_OPEN           = 0x00000800,
    FO_FILE_MODIFIED                = 0x00001000,
    FO_FILE_SIZE_CHANGED            = 0x00002000,
    FO_CLEANUP_COMPLETE             = 0x00004000,
    FO_TEMPORARY_FILE               = 0x00008000,
    FO_DELETE_ON_CLOSE              = 0x00010000,
    FO_OPENED_CASE_SENSITIVE        = 0x00020000,
    FO_HANDLE_CREATED               = 0x00040000,
    FO_FILE_FAST_IO_READ            = 0x00080000,
    FO_RANDOM_ACCESS                = 0x00100000,
    FO_FILE_OPEN_CANCELLED          = 0x00200000,
    FO_VOLUME_OPEN                  = 0x00400000,
    FO_REMOTE_ORIGIN                = 0x01000000,
    FO_DISALLOW_EXCLUSIVE           = 0x02000000,
    FO_SKIP_SET_EVENT               = 0x04000000,
    FO_SKIP_SET_FAST_IO             = 0x08000000,
    FO_INDIRECT_WAIT_OBJECT         = 0x10000000,
    FO_SECTION_MINSTORE_TREATMENT   = 0x20000000,
};

static const char* offset_names[__OFFSET_MAX][2] =
{
    [FILE_OBJECT_TYPE] = {"_FILE_OBJECT", "Type"},
    [FILE_OBJECT_FLAGS] = {"_FILE_OBJECT", "Flags"},
    [FILE_OBJECT_FILENAME] = {"_FILE_OBJECT", "FileName"},
    [FILE_OBJECT_SECTIONOBJECTPOINTER] = {"_FILE_OBJECT", "SectionObjectPointer"},
    [FILE_OBJECT_CURRENTBYTEOFFSET] = {"_FILE_OBJECT", "CurrentByteOffset"},
    [FILE_OBJECT_DEVICEOBJECT] = {"_FILE_OBJECT", "DeviceObject"},
    [DEVICE_OBJECT_DEVICETYPE] = {"_DEVICE_OBJECT", "DeviceType"},
    [SECTIONOBJECTPOINTER_DATASECTIONOBJECT] = {"_SECTION_OBJECT_POINTERS", "DataSectionObject"},
    [SECTIONOBJECTPOINTER_SHAREDCACHEMAP] = {"_SECTION_OBJECT_POINTERS", "SharedCacheMap"},
    [SECTIONOBJECTPOINTER_IMAGESECTIONOBJECT] = {"_SECTION_OBJECT_POINTERS", "ImageSectionObject"},
    [CONTROL_AREA_SEGMENT] = {"_CONTROL_AREA", "Segment"},
    [SEGMENT_CONTROLAREA] = {"_SEGMENT", "ControlArea"},
    [SEGMENT_SIZEOFSEGMENT] = {"_SEGMENT", "SizeOfSegment"},
    [SEGMENT_TOTALNUMBEROFPTES] = {"_SEGMENT", "TotalNumberOfPtes"},
    [SUBSECTION_NEXTSUBSECTION] = {"_SUBSECTION", "NextSubsection"},
    [SUBSECTION_SUBSECTIONBASE] = {"_SUBSECTION", "SubsectionBase"},
    [SUBSECTION_PTESINSUBSECTION] = {"_SUBSECTION", "PtesInSubsection"},
    [SUBSECTION_CONTROLAREA] = {"_SUBSECTION", "ControlArea"},
    [SUBSECTION_STARTINGSECTOR] = {"_SUBSECTION", "StartingSector"},
    [OBJECT_HEADER_BODY] = { "_OBJECT_HEADER", "Body" },
    [OBJECT_HEADER_HANDLE_COUNT] = { "_OBJECT_HEADER", "HandleCount" },
};

static const flags_str_t fo_flags_map =
{
    REGISTER_FLAG(FO_FILE_OPEN),
    REGISTER_FLAG(FO_SYNCHRONOUS_IO),
    REGISTER_FLAG(FO_ALERTABLE_IO),
    REGISTER_FLAG(FO_NO_INTERMEDIATE_BUFFERING),
    REGISTER_FLAG(FO_WRITE_THROUGH),
    REGISTER_FLAG(FO_SEQUENTIAL_ONLY),
    REGISTER_FLAG(FO_CACHE_SUPPORTED),
    REGISTER_FLAG(FO_NAMED_PIPE),
    REGISTER_FLAG(FO_STREAM_FILE),
    REGISTER_FLAG(FO_MAILSLOT),
    REGISTER_FLAG(FO_GENERATE_AUDIT_ON_CLOSE),
    REGISTER_FLAG(FO_DIRECT_DEVICE_OPEN),
    REGISTER_FLAG(FO_FILE_MODIFIED),
    REGISTER_FLAG(FO_FILE_SIZE_CHANGED),
    REGISTER_FLAG(FO_CLEANUP_COMPLETE),
    REGISTER_FLAG(FO_TEMPORARY_FILE),
    REGISTER_FLAG(FO_DELETE_ON_CLOSE),
    REGISTER_FLAG(FO_OPENED_CASE_SENSITIVE),
    REGISTER_FLAG(FO_HANDLE_CREATED),
    REGISTER_FLAG(FO_FILE_FAST_IO_READ),
    REGISTER_FLAG(FO_RANDOM_ACCESS),
    REGISTER_FLAG(FO_FILE_OPEN_CANCELLED),
    REGISTER_FLAG(FO_VOLUME_OPEN),
    REGISTER_FLAG(FO_REMOTE_ORIGIN),
    REGISTER_FLAG(FO_DISALLOW_EXCLUSIVE),
    REGISTER_FLAG(FO_SKIP_SET_EVENT),
    REGISTER_FLAG(FO_SKIP_SET_FAST_IO),
    REGISTER_FLAG(FO_INDIRECT_WAIT_OBJECT),
    REGISTER_FLAG(FO_SECTION_MINSTORE_TREATMENT),
};

// The buffers in the guest's kernel memory that files are copied through. A task has one to itself
// from its first chunk to its end: what another thread copies there meanwhile would be read as
// this file's.
class buffer_pools
{
public:
    // One that nobody uses, 0 when there is none
    addr_t take()
    {
        for (auto& [va, is_free]: pools)
            if (is_free)
            {
                is_free = false;
                return va;
            }
        return 0;
    }

    // One that was allocated for a task, which uses it
    void add_taken(addr_t va)
    {
        pools[va] = false;
    }

    // `va` is set to 0: given back twice it would be another task's
    void give_back(addr_t& va)
    {
        if (auto pool = pools.find(va); pool != pools.end())
            pool->second = true;
        va = 0;
    }

private:
    std::map<addr_t, bool> pools;   // whether it is free
};

struct task_t
{
public:
    enum class stage_t
    {
        pending,
        queryvolumeinfo,
        queryinfo,
        createsection,
        mapview,
        allocate_pool,
        unmapview,
        close_handle,
        memcpy,
        finished,
    };

    struct return_ctx
    {
        vmi_pid_t ret_pid{0};
        addr_t    ret_rsp{0};
        uint32_t  ret_tid{0};
        x86_registers_t regs;
    };

    enum class task_reason
    {
        write,
        createsection,
        del,
        invalid,
    };

private:
    uint64_t m_stack_marker{0};
    stage_t m_stage{stage_t::pending};
    stage_t m_old_stage{stage_t::pending};

public:
    handle_t handle;
    std::string filename;
    const task_reason reason{task_reason::invalid};

    return_ctx target;
    addr_t target_process_base{0};

    const addr_t file_obj{0};
    uint64_t fo_flags{0};
    uint64_t file_size{0};
    std::string file_sha256{""};
    uint64_t file_offset{0};
    uint64_t bytes_to_read{0};
    handle_t section_handle{0};
    addr_t view_base{0};
    uint64_t pid{0};
    uint64_t ppid{0};
    std::string process_name{0};
    uint64_t number{0};     // in the order they were added

    // information that is used after extracting the file to complete first NtWriteFile.
    addr_t first_len{0};
    addr_t first_str{0};
    std::optional<uint64_t> first_offset;

    uint64_t new_eof{0};

    int idx{0};

    bool extracted{false}; // indicates whether the file has been extracted from the guest system.
    bool append{false};    // indicates whether the file was opened with only the FILE_APPEND_DATA flag. If so, ByteOffset is ignored.
    bool closed{false};    // indicates whether the file handle was closed.
    bool mapped{false};    // a section of the file was made that can be written to.
    bool changed_unseen{false};    // the file has or may get data that no hook sees: only a new copy of all of it has it

    // Other threads' operations on the handle while an injected call of the task is in
    // flight, applied once the extraction is done: the file offset and the data of the
    // writes that returned, in their order, and a close of the handle.
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> deferred_writes;
    // What that vector holds, and whether any write had to be dropped. It is
    // Dom0 heap that two threads of a sample can fill at guest write speed for
    // as long as the injection is in flight -- a large file's extraction spans
    // many 1 MiB round trips -- and that with as many files as it has threads
    // for. Past the cap of one file or of all together the rest is dropped and
    // the copy is reported incomplete (fileextractor_fail), never silently
    // stale.
    static constexpr uint64_t DEFERRED_MAX_BYTES = 64ULL << 20;
    static constexpr uint64_t DEFERRED_MAX_TOTAL_BYTES = 256ULL << 20;
    // What an entry of the vector takes besides its data, which can be one byte
    static constexpr uint64_t DEFERRED_ENTRY_BYTES = 80;
    uint64_t deferred_bytes{0};
    bool deferred_dropped{false};

    // Whether a write of `len` bytes can wait. Asked before a byte of it is read into Dom0's heap:
    // `len` is the guest's, up to 4 GiB. `total` is what the writes of all tasks hold.
    bool room_to_defer(uint64_t len, uint64_t total) const
    {
        // A chunk for each page it touches
        const uint64_t cost = len + (len / VMI_PS_4KB + 2) * DEFERRED_ENTRY_BYTES;
        return !deferred_dropped && deferred_bytes + cost <= DEFERRED_MAX_BYTES && total + cost <= DEFERRED_MAX_TOTAL_BYTES;
    }

    void defer(uint64_t offset, const uint8_t* data, size_t size, uint64_t& total)
    {
        deferred_writes.emplace_back(offset, std::vector<uint8_t>(data, data + size));
        deferred_bytes += size + DEFERRED_ENTRY_BYTES;
        total += size + DEFERRED_ENTRY_BYTES;
    }

    void forget_deferred(uint64_t& total)
    {
        total -= deferred_bytes;
        deferred_bytes = 0;
        deferred_writes.clear();
        deferred_writes.shrink_to_fit();
        deferred_dropped = false;
    }
    bool incomplete{false};     // something is missing from the copy, for good
    bool close_deferred{false};

    // The event being dispatched is the return of the task's injected call: only then
    // do the thread's registers belong to the injection and get restored.
    bool on_return{false};

    union
    {
        struct
        {
            addr_t out{0};
        } queryvolumeinfo;

        struct
        {
            addr_t out;
        } queryinfo{0};

        struct
        {
            addr_t handle{0};
        } createsection;

        struct
        {
            addr_t base{0};
            addr_t size{0};
        } mapview;

        struct
        {
            size_t bytes_read{0};
            addr_t out{0};
            addr_t io_status_block{0};
        } readfile;
    };

    addr_t pool{0};

    task_t(handle_t handle_,
        std::string filename_,
        task_reason reason_,
        addr_t file_obj_)
        : handle(handle_)
        , filename(filename_)
        , reason(reason_)
        , file_obj(file_obj_)
    {}

    size_t name_bytes() const
    {
        return filename.size() + process_name.size();
    }

    uint64_t stack_marker()
    {
        // TODO Set initial random value and print this to log
        return 0x48711e5248711e52;
    }

    uint64_t* set_stack_marker()
    {
        m_stack_marker = stack_marker();
        return &m_stack_marker;
    }

    uint64_t stack_marker_va()
    {
        return m_stack_marker;
    }

    stage_t stage()
    {
        return m_stage;
    }

    void stage(const stage_t new_stage)
    {
        if (new_stage != m_stage)
        {
            m_old_stage = m_stage;
            m_stage = new_stage;
            PRINT_DEBUG("[FILEEXTRACTOR] [%lu] Stage switch: %s -> %s\n"
                , pid
                , to_str(m_old_stage).data()
                , to_str(m_stage).data()
            );
        }
    }

    // The copy there is stays as it is: the file is extracted again, into another one
    void start_over()
    {
        idx = 0;
        extracted = false;
        incomplete = false;
        file_size = 0;
        file_offset = 0;
        file_sha256.clear();
        stage(stage_t::pending);
    }

    // Every stage but pending and finished waits for the return of the call
    // injected on the task's thread (target)
    bool injection_in_flight()
    {
        return m_stage != stage_t::pending && m_stage != stage_t::finished;
    }

    std::string to_str(const stage_t stage)
    {

        switch (stage)
        {
            case stage_t::pending:
                return "pending";
            case stage_t::queryvolumeinfo:
                return "queryvolumeinfo";
            case stage_t::queryinfo:
                return "queryinfo";
            case stage_t::createsection:
                return "createsection";
            case stage_t::mapview:
                return "mapview";
            case stage_t::allocate_pool:
                return "allocate_pool";
            case stage_t::unmapview:
                return "unmapview";
            case stage_t::close_handle:
                return "close_handle";
            case stage_t::memcpy:
                return "memcpy";
            case stage_t::finished:
                return "finished";
            default:
                return "invalid";
        }
    }
};

struct createfile_result_t : public PluginResult
{
    createfile_result_t()
        : PluginResult(),
          handle(),
          append(),
          del()
    {
    }

    addr_t handle;
    bool append; // FILE_APPEND_DATA flag
    bool del; // FILE_DELETE_ON_CLOSE flag
};

/*
 * Some pages of a write's buffer as they are at the call. The buffer is copied to the file
 * at the return, and another thread of the guest can have changed it after the kernel read
 * it: what is not the same at both ends may not be what the file has. Which pages, the
 * guest cannot know, but for the first and the last one.
 */
class buffer_sample
{
public:
    static constexpr size_t MAX_PAGES = 8;

    // read(address, to, size) is false for what is not there, random(n) is below n
    template<typename Read, typename Random>
    void take(addr_t str, size_t len, Read&& read, Random&& random)
    {
        if (!len)
            return;

        const size_t in_page = str & (VMI_PS_4KB - 1);
        const size_t last = (in_page + len - 1) / VMI_PS_4KB;
        const auto take_page = [&](size_t page)
        {
            const size_t from = page ? page * VMI_PS_4KB - in_page : 0;
            const size_t to = std::min<size_t>(len, (page + 1) * VMI_PS_4KB - in_page);
            auto [it, is_new] = pages.try_emplace(page, to - from);
            if (is_new && !read(str + from, it->second.data(), to - from))
                it->second.clear();
        };

        take_page(0);
        take_page(last);
        if (last < MAX_PAGES)
            for (size_t page = 1; page < last; page++)
                take_page(page);
        else
            while (pages.size() < MAX_PAGES)
                take_page(1 + random(last - 1));
    }

    // Whether a page of the buffer, counted from its first one, is as it was. One that was not
    // there at the call may have been anything.
    bool same(size_t page, const uint8_t* data, size_t size) const
    {
        const auto it = pages.find(page);
        return it == pages.end() || (it->second.size() == size && !memcmp(it->second.data(), data, size));
    }

    size_t bytes() const
    {
        return pages.size() * VMI_PS_4KB;
    }

private:
    std::map<size_t, std::vector<uint8_t>> pages;
};

struct writefile_result_t : public PluginResult
{
    writefile_result_t()
        : PluginResult(),
          len(),
          str(),
          byteoffset(),
          idx(),
          file_obj(),
          task_number()
    {
    }

    uint64_t len;
    uint64_t str;
    uint64_t byteoffset;
    int idx;
    // The task when the call was made, it may extract the file at the return
    addr_t file_obj;
    uint64_t task_number;
    buffer_sample at_call;
};

struct eof_result_t : public PluginResult
{
    addr_t file_obj = 0;
    uint64_t task_number = 0;
    uint64_t eof = 0;
    bool allocation = false;    // FILE_ALLOCATION_INFORMATION
};

struct IO_STATUS_BLOCK_32
{
    uint32_t status;
    uint32_t info;
} __attribute__((packed));

struct IO_STATUS_BLOCK_64
{
    uint64_t status;
    uint64_t info;
} __attribute__((packed));

constexpr static uint32_t STATUS_SUCCESS = 0;
constexpr static uint32_t STATUS_PENDING = 0x103;
constexpr static uint32_t STATUS_END_OF_FILE = 0xC0000011;

struct _LARGE_INTEGER
{
    uint64_t QuadPart;
} __attribute__((packed));

// NOTE The size of structure should be 0x18
#define FileStandardInformation 5
struct FILE_STANDARD_INFORMATION
{
    uint64_t allocation_size;
    uint64_t end_of_file;
    uint32_t number_of_links;
    uint8_t  delete_pending;
    uint8_t  directory;
    uint16_t  dummy;
} __attribute__((packed));

#define FileFsDeviceInformation 4
struct FILE_FS_DEVICE_INFORMATION
{
    uint32_t device_type;
    uint32_t characteristics;
} __attribute__((packed));

// TODO Move into "task_t" as "MAX_READ_BYTES"
// The bytes copied per chunk, each costs three injected calls: map, copy, unmap.
// A multiple of the 64 KiB allocation granularity, which view offsets must keep.
static const uint64_t BYTES_TO_READ = 0x100000;

// FILE_FS_DEVICE_INFORMATION.DeviceType of a file on a disk, the only one extracted
static const uint32_t FILE_DEVICE_DISK = 7;
}
#endif // FILEDELETE_PRIVATE_H
