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

#ifndef UNIXSOCKETMON_H
#define UNIXSOCKETMON_H

#include <initializer_list>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "plugins/plugins_ex.h"
#include "plugins/helpers/return_hooks.h"
#include "plugins/output_format.h"

enum class address_use;

struct unixsocketmon_config
{
    uint64_t print_max_size;
};

// The two ends of a socket, as far as the kernel's structures say
struct socket_endpoints
{
    std::string protocol;           // TCP, UDP or the protocol number; empty for Unix sockets
    std::string local_ip;
    std::string remote_ip;
    int local_port = -1;
    int remote_port = -1;
    std::string local_path;         // Unix sockets: "" when unnamed, "@name" when abstract
    std::string remote_path;
    int local_family = -1;          // of an address that was given and says no place of these
    int remote_family = -1;
    uint16_t type = 0;              // SOCK_DGRAM..., 0 unknown
    bool inet = false;
    bool unix_socket = false;
    int connected = -1;             // -1 unknown, else whether the remote end is the peer the socket is connected to

    using value_t = std::variant<fmt::Nval<int>, fmt::Estr<std::string>>;
    std::vector<std::pair<std::string, value_t>> keyvals() const;
};

// Where a message's bytes are, as its iterator said when the call started:
// a receive fills them, and the kernel has advanced the iterator past them
// by its return
struct iter_snapshot
{
    uint8_t type = 0;
    uint64_t count = 0;
    addr_t ptr = 0;
    uint64_t nr_segs = 0;
    bool valid = false;
};

// A receive or a splice in progress, printed at its return
struct recvmsg_result : PluginResult
{
    uint32_t family = 0;
    socket_endpoints ep;
    iter_snapshot iter;
    addr_t msghdr = 0;
};

class unixsocketmon: public pluginex
{
public:
    uint64_t print_max_size;
    addr_t socket_ops;
    addr_t proto_ops_family;
    addr_t msghdr_msg_iter;
    addr_t iov_iter_iov;            // the iovec array, or the buffer itself for ITER_UBUF
    addr_t iovec_iov_base;
    addr_t iovec_iov_len;
    addr_t iov_iter_type = 0;
    addr_t iov_iter_count = 0;      // the whole request, every segment
    addr_t iov_iter_nr_segs = 0;
    size_t iovec_size = 16;
    // enum iter_type from the profile, -1 when this kernel has no such type
    int64_t iter_iovec = -1;
    int64_t iter_kvec = -1;
    int64_t iter_ubuf = -1;
    bool have_message = false;

    // For the endpoints; a flag is false when the profile lacks a member, and those are not printed
    bool have_inet = false;
    bool have_unix = false;
    bool have_msg_name = false;
    addr_t socket_sk = 0;
    addr_t socket_type = 0;         // 0: not in the profile
    addr_t sock_protocol = 0;
    addr_t skc_v6_daddr = 0;
    addr_t skc_v6_rcv_saddr = 0;
    addr_t unix_sock_addr = 0;
    addr_t unix_sock_peer = 0;
    addr_t unix_address_len = 0;
    addr_t unix_address_name = 0;
    addr_t msghdr_msg_name = 0;
    addr_t msghdr_msg_namelen = 0;

    // For what is moved without a message (hook_splices)
    addr_t file_private_data = 0;
    addr_t socket_file = 0;
    addr_t proto_ops_sendpage = 0;
    addr_t proto_ops_splice_read = 0;
    addr_t proto_sendpage = 0;
    addr_t skc_prot = 0;
    addr_t sock_no_sendpage = 0;
    addr_t inet_sendpage = 0;

    std::unique_ptr<libhook::SyscallHook> sockethook;
    std::vector<std::unique_ptr<libhook::SyscallHook>> inet_sendhooks, inet6_sendhooks, unix_sendhooks;
    std::unique_ptr<libhook::SyscallHook> connecthook;
    std::unique_ptr<libhook::SyscallHook> bindhook;
    std::unique_ptr<libhook::SyscallHook> listenhook;
    std::unique_ptr<libhook::SyscallHook> accepthook;
    std::vector<std::unique_ptr<libhook::SyscallHook>> recvhooks;
    std::unique_ptr<libhook::SyscallHook> splicesendhook;
    std::unique_ptr<libhook::SyscallHook> splicereceivehook;
    // Receives and splices in progress
    return_hooks<> ret_hooks;

    unixsocketmon(drakvuf_t drakvuf, const unixsocketmon_config* config, output_format_t output);
    event_response_t sock_send_msg_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t protocol_send_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t connect_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t bind_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t listen_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t graft_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t recvmsg_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t splice_send_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t splice_receive_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    event_response_t recvmsg_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
    std::vector<uint8_t> get_socket_message(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t* size);
    iter_snapshot snapshot_message(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t msghdr);
    std::vector<uint8_t> read_message(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const iter_snapshot& iter, uint64_t wanted);
    void print_message(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint32_t family, const socket_endpoints& ep,
        uint64_t size, const std::vector<uint8_t>& message);
    bool protocol_sends(uint32_t family) const;
    void record_send(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint32_t family_type);
    std::vector<std::unique_ptr<libhook::SyscallHook>> hook_protocol_sends(std::initializer_list<const char*> functions);
    // Of the socket that is the hooked function's first argument, or of another
    bool get_socket_family_type(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint32_t* family_type);
    bool get_socket_family_type(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t sock, uint32_t* family_type);
    void hook_splices(drakvuf_t drakvuf);
    addr_t socket_of_file(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t file);
    addr_t protocol_function(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t sock, addr_t member);
    bool sends_pages(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t sock);
    void record_splice(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t sock, const char* method);
    bool find_iov_iter_layout(drakvuf_t drakvuf);
    void find_endpoint_layout(drakvuf_t drakvuf);

    // Both ends of a socket from its struct sock, and the protocol
    socket_endpoints read_endpoints(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t socket, uint32_t family);
    socket_endpoints read_endpoints_sk(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t sk, uint32_t family);
    // A struct sockaddr given to a call on a socket of this family, as the remote end
    void read_sockaddr(vmi_instance_t vmi, access_context_t* ctx, addr_t addr, uint32_t len, uint32_t family, address_use use, socket_endpoints& ep);
    // The address of one message, as the remote end where it is that
    void read_message_name(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t msghdr, uint32_t family, address_use use, socket_endpoints& ep);
    // The path a Unix socket is bound to
    std::string read_unix_path(vmi_instance_t vmi, access_context_t* ctx, addr_t unix_sock);
};

#endif
