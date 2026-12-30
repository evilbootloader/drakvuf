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

/*
 * 1) ExAllocatePoolWithTag: is it TcpL or UdpA?
 *   - YES: breakpoint RSP
 * 2) RSP: RAX -> _TCP_LISTENER or _UDP_ENDPOINT
 *    - MEMTRAP W location
 * 3) MEMTRAP: Read info
 *    - YES: read string and remove trap
 */

#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <inttypes.h>
#include <dirent.h>
#include <err.h>

#include <byteswap.h>

#include <string>
#include <iostream>
#include <cassert>

#include <algorithm>
#include <optional>
#include <vector>

#include "plugins/plugins.h"
#include "plugins/output_format.h"
#include "libusermode/printers/utils.hpp"

#include "private.h"
#include "socketmon.h"

#define IPV4_ADDR_OFFSET 4
#define IPV6_ADDR_OFFSET 8

struct udp_offsets_t
{
    uint64_t family_1;
    uint64_t family_2;
    uint64_t local_port;
    uint64_t remote_port;
    uint64_t remote_addr;
};

static constexpr uint16_t win_7_sp1_ver     = 7601;
static constexpr uint16_t win_8_1_ver       = 9600;
static constexpr uint16_t win_serv_2016_ver = 14393;
static constexpr uint16_t win_10_1803_ver   = 17134;
static constexpr uint16_t win_serv_2019_ver = 17763;
static constexpr uint16_t win_10_1909_ver   = 18362;
static constexpr uint16_t win_10_21h2_ver   = 19044;
static constexpr uint16_t win_10_22h2_ver   = 19045;
static constexpr uint16_t win_10_23h2_ver   = 22631;

static const std::unordered_map<uint16_t, udp_offsets_t> udp_offsets_x86 =
{
    {
        win_7_sp1_ver,
        {
            .family_1    = 0x14,
            .family_2    = 0x0C,
            .local_port  = 0x48,
            .remote_port = 0x80,
            .remote_addr = 0x84
        }
    }
};

static const std::unordered_map<uint16_t, udp_offsets_t> udp_offsets_x64 =
{
    {
        win_7_sp1_ver,
        {
            .family_1    = 0x20,
            .family_2    = 0x14,
            .local_port  = 0x80,
            .remote_port = 0xE8,
            .remote_addr = 0xF0
        }
    },
    {
        win_8_1_ver,
        {
            .family_1    = 0x20,
            .family_2    = 0x18,
            .local_port  = 0x78,
            .remote_port = 0xE8,
            .remote_addr = 0xF0
        }
    },
    {
        win_serv_2016_ver,
        {
            .family_1    = 0x20,
            .family_2    = 0x18,
            .local_port  = 0x78,
            .remote_port = 0xE8,
            .remote_addr = 0xF0
        }
    },
    {
        win_10_1803_ver,
        {
            .family_1    = 0x20,
            .family_2    = 0x18,
            .local_port  = 0x78,
            .remote_port = 0xE8,
            .remote_addr = 0xF0
        }
    },
    {
        win_serv_2019_ver,
        {
            .family_1    = 0x20,
            .family_2    = 0x18,
            .local_port  = 0x78,
            .remote_port = 0xE8,
            .remote_addr = 0xF0
        }
    },
    {
        win_10_1909_ver,
        {
            .family_1    = 0x20,
            .family_2    = 0x18,
            .local_port  = 0x78,
            .remote_port = 0xE8,
            .remote_addr = 0xF0
        }
    },
    {
        win_10_21h2_ver,
        {
            .family_1    = 0x20,
            .family_2    = 0x18,
            .local_port  = 0xA0,
            .remote_port = 0x110,
            .remote_addr = 0x120
        }
    },
    {
        win_10_22h2_ver,
        {
            .family_1    = 0x20,
            .family_2    = 0x18,
            .local_port  = 0xA0,
            .remote_port = 0x110,
            .remote_addr = 0x120
        }
    },
    {
        win_10_23h2_ver,
        {
            .family_1    = 0x20,
            .family_2    = 0x18,
            .local_port  = 0xA0,
            .remote_port = 0x128,
            .remote_addr = 0x130
        }
    }
};

static const uint16_t* get_tcp_offsets(uint16_t buildnumber)
{
    if (buildnumber == win_7_sp1_ver)
        return win7_sp1_tcp_offsets;
    if (buildnumber == win_10_1803_ver)
        return win10_1803_tcp_offsets;
    if (buildnumber == win_10_1909_ver)
        return win10_1909_tcp_offsets;
    if (buildnumber == win_serv_2019_ver)
        return winserv_2019_tcp_offsets;
    if (buildnumber >= win_10_21h2_ver && buildnumber <= win_10_23h2_ver)
        return win10_21h2_23h2_tcp_offsets;
    return nullptr;
}

static char* ipv4_to_str(uint8_t ipv4[4])
{
    return g_strdup_printf("%u.%u.%u.%u", ipv4[0], ipv4[1], ipv4[2], ipv4[3]);
}

static char* ipv6_to_str(uint8_t ipv6[16])
{
    return g_strdup_printf("%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
            ipv6[0], ipv6[1], ipv6[2], ipv6[3],
            ipv6[4], ipv6[5], ipv6[6], ipv6[7],
            ipv6[8], ipv6[9], ipv6[10], ipv6[11],
            ipv6[12], ipv6[13], ipv6[14], ipv6[15]);
}

static char* read_ipv4_string(vmi_instance_t vmi, access_context_t& ctx, addr_t addr, uint16_t* addressfamily)
{
    uint8_t ip[4]  = {0};

    if ( addr )
    {
        ctx.addr = addr;
        if ( VMI_FAILURE == vmi_read(vmi, &ctx, sizeof(ip), ip, NULL) )
            return nullptr;
    }

    return ipv4_to_str(ip);
}

static char* read_ipv6_string(vmi_instance_t vmi, access_context_t& ctx, addr_t addr, uint16_t* addressfamily)
{
    uint8_t ip[16]  = {0};

    if ( addr )
    {
        ctx.addr = addr;
        if ( VMI_FAILURE == vmi_read(vmi, &ctx, sizeof(ip), ip, NULL) )
            return nullptr;
    }

    // RemoteIp:0000:0000:0000:0000:0000:ffff:0a64:26c1
    // According to https://www.ibm.com/docs/en/zos/2.1.0?topic=addresses-ipv4-mapped-ipv6
    // Ipv4 address can be converted to Ipv6 address with the following mask:
    // |     80 bits    |  16  |   32 bits    |
    // | 0000------0000 | FFFF | Ipv4 address |
    //
    // We want to convert this ipv6 address to ipv4 address because in the end tcpdump will have ipv4 address.
    //
    if (!memcmp(ip, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xFF\xFF", 12))
    {
        *addressfamily = AF_INET;
        return ipv4_to_str(&ip[12]);
    }

    return ipv6_to_str(ip);
}

static char* read_ip_string(vmi_instance_t vmi, access_context_t& ctx, addr_t addr, uint16_t* addressfamily)
{
    if (*addressfamily == AF_INET)
        return read_ipv4_string(vmi, ctx, addr, addressfamily);

    if (*addressfamily == AF_INET6)
        return read_ipv6_string(vmi, ctx, addr, addressfamily);

    return nullptr;
}

static char const* udp_addressfamily_string(int family)
{
    return (family == AF_INET) ? "UDPv4" : "UDPv6";
}

static char const* tcp_addressfamily_string(int family)
{
    return (family == AF_INET) ? "TCPv4" : "TCPv6";
}

static void print_udp_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, socketmon* s, proc_data_t const& owner_proc_data, int addressfamily, char const* lip, int localport, char const* rip, int remoteport)
{
    fmt::print(s->format, "socketmon", drakvuf, info,
        keyval("Owner", fmt::Estr(owner_proc_data.name)),
        keyval("OwnerId", fmt::Nval(owner_proc_data.userid)),
        keyval("OwnerPID", fmt::Nval(owner_proc_data.pid)),
        keyval("OwnerPPID", fmt::Nval(owner_proc_data.ppid)),
        keyval("Protocol", fmt::Rstr(udp_addressfamily_string(addressfamily))),
        keyval("RemoteIp", fmt::Rstr(rip ?: "")),
        keyval("RemotePort", fmt::Nval(remoteport)),
        keyval("LocalIp", fmt::Rstr(lip ?: "")),
        keyval("LocalPort", fmt::Nval(localport))
    );
}

// `owner`: null where it is not known
static void print_tcpe(drakvuf_t drakvuf, drakvuf_trap_info_t* info, socketmon* s, proc_data_t const* owner,
    int addressfamily, char const* lip, int localport, char const* rip, int remoteport)
{
    std::optional<fmt::Estr<const char*>> name;
    std::optional<fmt::Nval<int64_t>> user;
    std::optional<fmt::Nval<vmi_pid_t>> pid, ppid;
    if (owner)
    {
        name = fmt::Estr(owner->name);
        user = fmt::Nval(owner->userid);
        pid = fmt::Nval(owner->pid);
        ppid = fmt::Nval(owner->ppid);
    }
    fmt::print(s->format, "socketmon", drakvuf, info,
        keyval("Owner", name),
        keyval("OwnerId", user),
        keyval("OwnerPID", pid),
        keyval("OwnerPPID", ppid),
        keyval("Protocol", fmt::Rstr(tcp_addressfamily_string(addressfamily))),
        keyval("LocalIp", fmt::Rstr(lip ?: "")),
        keyval("LocalPort", fmt::Nval(localport)),
        keyval("RemoteIp", fmt::Rstr(rip ?: "")),
        keyval("RemotePort", fmt::Nval(remoteport))
    );
}

template<typename tcp_endpoint_struct, typename inetaf_struct, typename addr_info_struct>
static event_response_t tcpe_old_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    socketmon* s = (socketmon*)info->trap->data;

    char* rip = nullptr;

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.dtb                 = info->regs->cr3;

    proc_data_t owner_proc_data = {};
    tcp_endpoint_struct tcpe    = {};
    inetaf_struct inetaf        = {};
    addr_info_struct addrinfo   = {};
    uint16_t family             = 0;

    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);

    ctx.addr = info->regs->rcx;
    if ( VMI_FAILURE == vmi_read(vmi, &ctx, sizeof(tcpe), &tcpe, NULL) )
        goto done;

    if ( tcpe.state >= __TCP_STATE_MAX )
    {
        PRINT_DEBUG("[SOCKETMON] tcpe.state >= __TCP_STATE_MAX\n");
        goto done;
    }

    // Convert ports to little endian
    tcpe.localport  = __bswap_16(tcpe.localport);
    tcpe.remoteport = __bswap_16(tcpe.remoteport);

    ctx.addr = tcpe.inetaf;
    if ( VMI_FAILURE == vmi_read(vmi, &ctx, sizeof(inetaf), &inetaf, NULL) )
        goto done;

    ctx.addr = tcpe.addrinfo;
    if ( VMI_FAILURE == vmi_read(vmi, &ctx, sizeof(addrinfo), &addrinfo, NULL) )
        goto done;

    family = inetaf.addressfamily;
    rip = read_ip_string(vmi, ctx, addrinfo.remote, &family);
    if (!rip) goto done;

    if (!drakvuf_get_process_data(drakvuf, tcpe.owner, &owner_proc_data))
        goto done;

    if (family == AF_INET)
        print_tcpe(drakvuf, info, s, &owner_proc_data, family, "127.0.0.1", tcpe.localport, rip, tcpe.remoteport);
    else
        print_tcpe(drakvuf, info, s, &owner_proc_data, family, "::1", tcpe.localport, rip, tcpe.remoteport);

done:
    g_free(const_cast<char*>(owner_proc_data.name));
    g_free(rip);
    drakvuf_release_vmi(drakvuf);
    return 0;
}

static event_response_t tcpe_x86_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    return tcpe_old_cb<tcp_endpoint_x86, inetaf_x86, addr_info_x86>(drakvuf, info);
}

static event_response_t tcpe_win81_x64_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    return tcpe_old_cb<tcp_endpoint_win81_x64, inetaf_win81_x64, addr_info_x64>(drakvuf, info);
}

static event_response_t tcpe_win10_x64_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    return tcpe_old_cb<tcp_endpoint_win10_x64, inetaf_win10_x64, addr_info_x64>(drakvuf, info);
}

static uint16_t tcp_get_family(vmi_instance_t vmi, addr_t rcx, uint16_t buildnumber)
{
    addr_t ptr = 0;
    uint16_t family = 0;
    const uint16_t* offsets = get_tcp_offsets(buildnumber);
    if (!offsets)
        return 0;

    if (VMI_SUCCESS != vmi_read_addr_va(vmi, rcx + offsets[IP_FAMILY_OFF0], 0, &ptr))
        return 0;

    if (VMI_SUCCESS != vmi_read_16_va(vmi, ptr + offsets[IP_FAMILY_OFF1], 0, &family))
        return 0;
    return family;
}

static std::pair<uint16_t, uint16_t> tcp_get_port(vmi_instance_t vmi, addr_t rcx, uint16_t buildnumber)
{
    uint16_t rport = 0, lport = 0;
    const uint16_t* offsets = get_tcp_offsets(buildnumber);
    if (!offsets)
        return std::make_pair(0, 0);

    vmi_read_16_va(vmi, rcx + offsets[LOCAL_PORT],  0, &lport);
    vmi_read_16_va(vmi, rcx + offsets[REMOTE_PORT], 0, &rport);
    lport = __bswap_16(lport);
    rport = __bswap_16(rport);
    return std::make_pair(lport, rport);
}

static char* tcp_get_addr(vmi_instance_t vmi, addr_t rcx, uint16_t buildnumber, uint16_t family)
{
    addr_t ptr = 0;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_PID,
        .pid                 = 4
    );

    const uint16_t* offsets = get_tcp_offsets(buildnumber);
    if (!offsets)
        return nullptr;

    if (VMI_SUCCESS != vmi_read_addr_va(vmi, rcx + offsets[REMOTE_ADDR_OFF0], 0, &ptr))
        return nullptr;
    return read_ip_string(vmi, ctx, ptr + offsets[REMOTE_ADDR_OFF1], &family);
}

static addr_t tcp_get_owner(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, socketmon* s, addr_t block)
{
    tcp_owner::block values{};
    // Its end may be on a page that is not there
    if (VMI_SUCCESS != vmi_read_va(vmi, block + tcp_owner::FIRST, 4, sizeof(values), values.data(), nullptr))
        for (size_t i = 0; i < values.size(); i++)
            if (VMI_SUCCESS != vmi_read_64_va(vmi, block + tcp_owner::FIRST + i * sizeof(values[i]), 4, &values[i]))
                values[i] = 0;

    return s->owner.find(values, info->attached_proc_data.base_addr, [&](addr_t address)
    {
        vmi_pid_t pid = 0;
        // Aligned, and the kernel's: most of the block is counters and flags
        return !(address & 15) && address >> 47 == 0x1ffff && drakvuf_is_process(drakvuf, info->regs->cr3, address) &&
            drakvuf_get_process_pid(drakvuf, address, &pid) && pid > 0;
    });
}

static event_response_t tcp_tcb_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    socketmon* s = (socketmon*)info->trap->data;
    vmi_lock_guard vmi(drakvuf);

    auto arg            = drakvuf_get_function_argument(drakvuf, info, 1);
    auto family         = tcp_get_family(vmi, arg, s->build.buildnumber);
    auto [lport, rport] = tcp_get_port  (vmi, arg, s->build.buildnumber);
    auto remote         = tcp_get_addr  (vmi, arg, s->build.buildnumber, family);
    auto local          = family == AF_INET ? "127.0.0.1" : "::1";

    // Not the process that runs now: of many connects at once Windows makes some later, in a thread of its own
    proc_data_t owner{};
    const addr_t process = tcp_get_owner(drakvuf, info, vmi, s, arg);
    const bool known = process && drakvuf_get_process_data(drakvuf, process, &owner);
    print_tcpe(drakvuf, info, s, known ? &owner : nullptr, family, local, lport, remote, rport);
    if (known)
        g_free(const_cast<char*>(owner.name));
    if (s->owner.given_up())
        fmt::print(s->format, "socketmon", drakvuf, nullptr,
            keyval("Event", fmt::Rstr("not_tracked")),
            keyval("Reason", fmt::Qstr("whose a TCP connection is was not found in this Windows' connections: their records name nobody"))
        );

    g_free(remote);
    return VMI_EVENT_RESPONSE_NONE;
}

static proc_data_t* udp_get_process_data(drakvuf_t drakvuf, vmi_instance_t vmi, addr_t udp_info)
{
    proc_data_t* data = new proc_data_t();
    addr_t process_ptr;
    // 0x28 offset - EPROCESS* of a calling process
    // Tested on Win 10 x64 21H1 and Win 7 SP1 x64
    if (VMI_SUCCESS != vmi_read_addr_va(vmi, udp_info + 0x28, 4, &process_ptr))
    {
        PRINT_DEBUG("[SOCKETMON] Failed to read process ptr\n");
        delete data;
        return nullptr;
    }

    if (!drakvuf_get_process_data(drakvuf, process_ptr, data))
    {
        PRINT_DEBUG("[SOCKETMON] Failed to get process data\n");
        delete data;
        return nullptr;
    }
    return data;
}

static bool udp_get_local_info(vmi_instance_t vmi, const udp_offsets_t& off, addr_t udp_info, uint16_t family, char** lip, uint16_t* lport)
{
    if (VMI_FAILURE == vmi_read_16_va(vmi, udp_info + off.local_port, 0, lport))
    {
        return false;
    }
    *lport = __bswap_16(*lport);
    *lip   = strdup(family == AF_INET ? "127.0.0.1" : "::1");
    return true;
}

static bool udp_get_remote_info(vmi_instance_t vmi, const udp_offsets_t& off, addr_t udp_info, addr_t message, uint16_t* family, char** rip, uint16_t* rport)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_PID,
        .pid                 = 0
    );
    // This works for win7 sp1 x86/x64.
    //
    sockaddr_in6 sockaddr{};
    // struct sockaddr_in*, tested on Win7 sp1 x64/x86 and Win10 21H1 x64.
    //
    addr_t sockaddr_ptr{};
    if (VMI_SUCCESS != vmi_read_addr_va(vmi, message + 4 * vmi_get_address_width(vmi), 0, &sockaddr_ptr))
    {
        PRINT_DEBUG("[SOCKETMON] UdpSendMessages failed to read sockaddr ptr\n");
        return false;
    }

    if (sockaddr_ptr)
    {
        if (VMI_SUCCESS != vmi_read_va(vmi, sockaddr_ptr, 0, sizeof(sockaddr_in6), &sockaddr, NULL))
            return false;
        *rport  = __bswap_16(sockaddr.sin6_port);
        *family = sockaddr.sin6_family;
        *rip    = sockaddr.sin6_family == AF_INET ?
            read_ip_string(vmi, ctx, sockaddr_ptr + offsetof(sockaddr_in,  sin_addr), family) :
            read_ip_string(vmi, ctx, sockaddr_ptr + offsetof(sockaddr_in6, sin6_addr), family);

    }
    else
    {
        addr_t raddr{};
        addr_t family_addr{};
        if (VMI_SUCCESS != vmi_read_addr_va(vmi, udp_info + off.family_1, 0, &family_addr) ||
            VMI_SUCCESS != vmi_read_16_va  (vmi, family_addr + off.family_2, 0, family))
        {
            return false;
        }
        if (VMI_FAILURE == vmi_read_addr_va(vmi, udp_info + off.remote_addr, 0, &raddr) || !raddr)
            return false;
        if (VMI_FAILURE == vmi_read_addr_va(vmi, raddr + 2 * vmi_get_address_width(vmi), 0, &raddr) || !raddr)
            return false;
        *rip = read_ip_string(vmi, ctx, raddr, family);
        if (VMI_FAILURE == vmi_read_16_va(vmi, udp_info + off.remote_port, 0, rport))
            return false;
        *rport = __bswap_16(*rport);
    }
    return true;
}

static event_response_t udp_send_internal(drakvuf_t drakvuf, drakvuf_trap_info_t* info, socketmon* s, const udp_offsets_t& offsets)
{
    // Undocumented
    addr_t udp_info = drakvuf_get_function_argument(drakvuf, info, 1);
    // Undocumented
    addr_t message  = drakvuf_get_function_argument(drakvuf, info, 2);

    uint16_t family = 0;
    uint16_t rport  = 0;
    uint16_t lport  = 0;
    char* rip       = nullptr;
    char* lip       = nullptr;

    vmi_lock_guard vmi(drakvuf);

    if (!udp_get_remote_info(vmi, offsets, udp_info, message, &family, &rip, &rport))
    {
        PRINT_DEBUG("[SOCKETMON] Failed to get remote ip info\n");
        return VMI_EVENT_RESPONSE_NONE;
    }

    if (!udp_get_local_info(vmi, offsets, udp_info, family, &lip, &lport))
    {
        PRINT_DEBUG("[SOCKETMON] Failed to get local ip info\n");
    }

    proc_data_t* data = udp_get_process_data(drakvuf, vmi, udp_info);
    if (data)
    {
        print_udp_info(drakvuf, info, s, *data, family, lip, lport, rip, rport);
        g_free(const_cast<char*>(data->name));
        delete data;
    }
    g_free(rip);
    g_free(lip);
    return VMI_EVENT_RESPONSE_NONE;
}

static event_response_t udp_send_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    socketmon* s = (socketmon*)info->trap->data;

    if (s->pm == VMI_PM_IA32E)
    {
        if (udp_offsets_x64.count(s->build.buildnumber))
            return udp_send_internal(drakvuf, info, s, udp_offsets_x64.at(s->build.buildnumber));
    }
    else
    {
        if (udp_offsets_x86.count(s->build.buildnumber))
            return udp_send_internal(drakvuf, info, s, udp_offsets_x86.at(s->build.buildnumber));
    }
    return VMI_EVENT_RESPONSE_NONE;
}

/* ----------------------------------------------------- */

/*
 * A name can be in a page that is not in memory yet: the function reads it
 * after this, and the page comes in then. The record says so with null, which
 * "" is not.
 */
static void print_dns_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, socketmon* sm, const std::optional<std::string>& dns_name)
{
    std::optional<fmt::Estr<std::string>> name;
    if (dns_name)
        name = fmt::Estr(*dns_name);
    fmt::print(sm->format, "socketmon", drakvuf, info,
        keyval("DnsName", name)
    );
}

static std::optional<std::string> read_dns_name(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    char* text = drakvuf_read_ascii_str(drakvuf, info, addr);
    if (!text)
        return {};
    std::string name(text);
    g_free(text);
    return name;
}

static std::optional<std::string> read_wide_dns_name(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = addr
    );
    vmi_lock_guard vmi(drakvuf);
    // Counts the NUL: 0 is a name that cannot be read to its end
    if (!drakvuf_wchar_string_length(drakvuf, &ctx))
        return {};
    unicode_string_t* text = drakvuf_read_wchar_string(drakvuf, &ctx);
    if (!text)
        return {};
    std::string name(text->contents ? (const char*)text->contents : "");
    vmi_free_unicode_str(text);
    return name;
}

static event_response_t trap_DnsQuery_A_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    hook_target_entry_t* target = (hook_target_entry_t*)info->trap->data;
    socketmon* sm = (socketmon*)target->plugin;

    addr_t domain_name_addr = drakvuf_get_function_argument(drakvuf, info, 1);

    print_dns_info(drakvuf, info, sm, read_dns_name(drakvuf, info, domain_name_addr));

    return 0;
}

static event_response_t trap_DnsQuery_W_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    hook_target_entry_t* target = (hook_target_entry_t*)info->trap->data;
    socketmon* sm = (socketmon*)target->plugin;

    addr_t domain_name_addr = drakvuf_get_function_argument(drakvuf, info, 1);

    print_dns_info(drakvuf, info, sm, read_wide_dns_name(drakvuf, info, domain_name_addr));

    return 0;
}

// Works on Windows 7
template <typename dns_query_ex_w_string_t>
static event_response_t trap_DnsQueryExW_impl(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    hook_target_entry_t* target = (hook_target_entry_t*)info->trap->data;
    socketmon* sm = (socketmon*)target->plugin;

    // Read strange function-specific string
    dns_query_ex_w_string_t function_specific_string;
    bool read = false;
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = drakvuf_get_function_argument(drakvuf, info, 1)
        );
        auto vmi = vmi_lock_guard(drakvuf);
        read = VMI_SUCCESS == vmi_read(vmi, &ctx, sizeof(function_specific_string), &function_specific_string, NULL);
    }

    std::optional<std::string> name;
    if (read)
        name = read_wide_dns_name(drakvuf, info, function_specific_string.pBuffer);
    print_dns_info(drakvuf, info, sm, name);

    return 0;
}

static event_response_t trap_DnsQueryExW_x64_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    return trap_DnsQueryExW_impl<dns_query_ex_w_string_x64_t>(drakvuf, info);
}

static event_response_t trap_DnsQueryExW_x86_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    return trap_DnsQueryExW_impl<dns_query_ex_w_string_x86_t>(drakvuf, info);
}

// Works on Windows 7
static event_response_t trap_DnsQueryExA_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    hook_target_entry_t* target = (hook_target_entry_t*)info->trap->data;
    socketmon* sm = (socketmon*)target->plugin;

    addr_t domain_name_addr = drakvuf_get_function_argument(drakvuf, info, 1);

    print_dns_info(drakvuf, info, sm, read_dns_name(drakvuf, info, domain_name_addr));

    return 0;
}

// Works on Windows 8+
static event_response_t trap_DnsQueryEx_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    hook_target_entry_t* target = (hook_target_entry_t*)info->trap->data;
    socketmon* sm = (socketmon*)target->plugin;

    addr_t query_request_addr = drakvuf_get_function_argument(drakvuf, info, 1);
    int query_name_offset = drakvuf_get_process_address_width(drakvuf, info);

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.dtb = info->regs->cr3;
    ctx.addr = query_request_addr + query_name_offset;

    std::optional<std::string> name;
    addr_t query_name_addr = 0;
    if (VMI_SUCCESS == drakvuf_read_addr(drakvuf, info, &ctx, &query_name_addr))
        name = read_wide_dns_name(drakvuf, info, query_name_addr);
    print_dns_info(drakvuf, info, sm, name);

    return 0;
}

/*
 * AFD's control codes for a socket (_AFD_CONTROL_CODE: FILE_DEVICE_NETWORK
 * shifted by 12, not by 16 as CTL_CODE does -- so 0x12003, not the
 * 0x12000f of a CTL_CODE on the same device type, which NSI uses).
 */
#define IOCTL_AFD_BIND          0x12003
#define IOCTL_AFD_CONNECT       0x12007
#define IOCTL_AFD_START_LISTEN  0x1200B
#define IOCTL_AFD_SEND          0x1201F
#define IOCTL_AFD_SUPER_CONNECT 0x120C7     // ConnectEx

// _FILE_OBJECT.Type
#define IO_TYPE_FILE            5

// A send's bytes printed at most
#define AFD_SEND_MAX            4096
// Buffers of one send summed into its size at most
#define AFD_SEND_MAX_BUFFERS    64

// "203.0.113.7:443" or "[2001:db8::1]:443" (format_sockaddr) as address and port
static bool split_endpoint(const std::string& text, std::string& ip, int& port)
{
    auto colon = text.rfind(':');
    if (colon == std::string::npos || colon == 0)
        return false;
    ip = text.substr(0, colon);
    if (ip.size() > 1 && ip.front() == '[' && ip.back() == ']')
        ip = ip.substr(1, ip.size() - 2);
    port = atoi(text.c_str() + colon + 1);
    return true;
}

static bool is_text(const std::vector<uint8_t>& data)
{
    return !data.empty() && std::all_of(data.begin(), data.end(), [](uint8_t c)
    {
        return (c >= 0x20 && c < 0x7f) || c == '\t' || c == '\r' || c == '\n';
    });
}

/*
 * Whether a handle is open on AFD's device. Winsock opens
 * \Device\Afd\Endpoint, but AFD makes a socket whatever follows the device,
 * and what follows is the opener's to choose, as is the name of an ordinary
 * file: it says nothing. The kernel's FILE_OBJECT has the device. There is
 * one of AFD, which stays: its address is all that is compared once it is
 * known, by its driver, or by its own name.
 */
static bool is_afd_socket(socketmon* s, drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t handle, addr_t* socket)
{
    const addr_t process = drakvuf_get_current_process(drakvuf, info);
    const addr_t object = process ? drakvuf_get_obj_by_handle(drakvuf, process, handle) : 0;
    if (!object)
        return false;

    const addr_t file = object + s->object_header_body;
    *socket = file;
    addr_t device = 0, driver = 0;
    {
        vmi_reader_guard vmi(drakvuf);
        uint16_t type = 0;
        if (VMI_SUCCESS != vmi_read_16_va(vmi, file, 0, &type) || type != IO_TYPE_FILE ||
            VMI_SUCCESS != vmi_read_addr_va(vmi, file + s->file_object_device, 0, &device) || !device)
            return false;

        const addr_t afd = s->afd_device.load();
        if (afd)
            return device == afd;

        if (VMI_SUCCESS != vmi_read_addr_va(vmi, device + s->device_object_driver, 0, &driver))
            driver = 0;
    }

    unicode_string_t* name = driver ? drakvuf_read_unicode_va(drakvuf, driver + s->driver_object_name, 0) : nullptr;
    const bool known = name && name->contents;
    bool afd = known && !g_ascii_strcasecmp((const char*)name->contents, "\\Driver\\AFD");
    if (name)
        vmi_free_unicode_str(name);

    if (!afd)
    {
        char* filename = drakvuf_get_filename_from_handle(drakvuf, info, handle);
        const char* rest = filename && g_str_has_prefix(filename, "\\Device\\Afd") ? filename + strlen("\\Device\\Afd") : nullptr;
        afd = rest && (!*rest || *rest == '\\');
        const bool other = filename && g_str_has_prefix(filename, "\\Device\\");
        g_free(filename);

        // Neither name is in memory. The codes are AFD's, and nobody else is known to use them
        if (!afd && !other && !known)
        {
            if (!s->afd_unknown_said.exchange(true))
                fmt::print(s->format, "socketmon_fail", drakvuf, info,
                    keyval("Message", fmt::Qstr("the device of a request with a code of AFD's could not be read: such requests are recorded as AFD's"))
                );
            return true;
        }
    }

    if (afd)
        s->afd_device = device;
    return afd;
}

// A bind or a connect that has not returned
struct afd_result_t : public call_result_t
{
    std::pair<vmi_pid_t, uint64_t> key;
    afd_address address;
    bool bind = false;
    unsigned others = 0;    // returns of other calls that came here meanwhile
};

/*
 * AFD refuses a second connect of a connected stream socket, and a second bind
 * of a bound one, and says so at the return: until then a request is only what
 * the program asks for. One that is under way (STATUS_PENDING) was not refused.
 *
 * Every system call returns through this address. A request of Winsock's is
 * back at once. One on a handle opened for synchronous I/O waits for the
 * other side, and its thread can end there: it is given up after so many
 * returns of others, and what it asked for is then said to be unconfirmed.
 */
#define AFD_RETURN_MAX_OTHERS   4096

static void afd_settle(socketmon* s, const afd_result_t& call, bool returned, bool success)
{
    std::lock_guard<std::mutex> lock(s->afd_mtx);
    auto& known = call.bind ? s->afd_bound : s->afd_peers;
    if (!returned)
    {
        // The one from before stays, where there is one of this socket: a connected socket would refuse
        auto it = known.find(call.key);
        if (it == known.end() || it->second.socket != call.address.socket)
            it = known.insert_or_assign(call.key, call.address).first;
        it->second.confirmed = false;
        return;
    }
    if (!success)
        return;
    known.insert_or_assign(call.key, call.address);
    // A socket is bound before it is connected: a handle that was another's until now
    if (call.bind)
        s->afd_peers.erase(call.key);
}

static event_response_t afd_return_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto s = get_trap_plugin<socketmon>(info);
    auto call = get_trap_params<afd_result_t>(info);
    const bool returned = call->verify_result_call_params(drakvuf, info);
    if (!returned && ++call->others < AFD_RETURN_MAX_OTHERS)
        return VMI_EVENT_RESPONSE_NONE;

    afd_settle(s, *call, returned, static_cast<int32_t>(info->regs->rax) >= 0);
    s->destroy_trap(info->trap);
    return VMI_EVENT_RESPONSE_NONE;
}

static void afd_wait(socketmon* s, drakvuf_trap_info_t* info, const std::pair<vmi_pid_t, uint64_t>& key, const afd_address& address, bool bind)
{
    afd_result_t call;
    call.key = key;
    call.address = address;
    call.bind = bind;
    call.set_result_call_params(info);
    auto trap = s->register_prepared_trap<afd_result_t>(info, afd_return_cb, breakpoint_by_dtb_searcher(), "AFD request return",
            [&](drakvuf_trap_t*, afd_result_t* params)
    {
        *params = call;
    });
    if (!trap)
        afd_settle(s, call, false, false);
}

// Where this socket was bound or connected, nothing if that is not known. Call with afd_mtx held.
static const afd_address* afd_find(const std::map<std::pair<vmi_pid_t, uint64_t>, afd_address>& known, const std::pair<vmi_pid_t, uint64_t>& key, addr_t socket)
{
    auto it = known.find(key);
    return it != known.end() && it->second.socket == socket ? &it->second : nullptr;
}

/*
 * A connect of a socket that does not block (after FIONBIO, as curl does) is
 * a request on a helper of mswsock's, one for all sockets of the process,
 * and names the socket in its third field. AFD reads that field on
 * a helper only; on a socket it is whatever the program left there. Opened
 * under another name a helper is not known as one: the sends then have no
 * address, not a wrong one.
 */
static bool is_afd_connect_helper(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t handle)
{
    char* filename = drakvuf_get_filename_from_handle(drakvuf, info, handle);
    const bool helper = filename && !g_ascii_strcasecmp(filename, "\\Device\\Afd\\AsyncConnectHlp");
    g_free(filename);
    return helper;
}

// No key where the address is the kernel's word
static std::vector<std::pair<std::string, fmt::Nval<int>>> unconfirmed(const afd_address* address)
{
    if (!address || address->confirmed)
        return {};
    return { keyval("Unconfirmed", fmt::Nval(1)) };
}

/*
 * NTSTATUS NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext,
 *     IoStatusBlock, IoControlCode, InputBuffer, InputBufferLength, ...)
 *
 * mswsock's requests of AFD, which tcpip's hooks see only as far as a TCP
 * connection or a UDP send: a bind and a listen (the sample serving), a
 * connect before it completes or fails, a send's bytes. Read at the
 * service's entry, in the caller's buffers.
 *
 * The structures are AFD's and undocumented; their layouts are the ones
 * public AFD clients use (Windows 10 x64), pointer-sized fields 4 bytes in
 * a 32-bit process, whose buffers AFD takes as they are. Those of a 64-bit
 * process are right on Windows 11 23H2 (curl's bind, listen, connects and
 * sends, 2026-12-29). KNOWN GAP: a 32-bit process's were not compared with
 * a trace; an accept's peer and a receive's bytes exist only at the return
 * and are not read.
 */
static event_response_t afd_ioctl_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    socketmon* s = (socketmon*)info->trap->data;
    const uint32_t code = (uint32_t)drakvuf_get_function_argument(drakvuf, info, 6);
    if (code != IOCTL_AFD_BIND && code != IOCTL_AFD_CONNECT && code != IOCTL_AFD_START_LISTEN && code != IOCTL_AFD_SEND &&
        code != IOCTL_AFD_SUPER_CONNECT)
        return VMI_EVENT_RESPONSE_NONE;

    const addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    const addr_t input = drakvuf_get_function_argument(drakvuf, info, 7);
    const uint32_t input_length = (uint32_t)drakvuf_get_function_argument(drakvuf, info, 8);
    if (!input || !input_length)
        return VMI_EVENT_RESPONSE_NONE;

    // The same codes on another device are another driver's
    addr_t socket = 0;
    if (!is_afd_socket(s, drakvuf, info, handle, &socket))
        return VMI_EVENT_RESPONSE_NONE;

    const bool is32 = drakvuf_get_address_width(drakvuf) == 4 || drakvuf_is_wow64(drakvuf, info);
    const size_t ptr_size = is32 ? 4 : 8;
    // The kernel does not look at a handle's two low bits
    const auto key = std::make_pair(info->proc_data.pid, (uint64_t)handle & ~3ULL);

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3
    );
    // This vCPU's reader instance, its translations of the caller's address
    // space flushed: another vCPU may have changed them since
    {
        vmi_reader_guard vmi(drakvuf);
        vmi_v2pcache_flush(vmi, info->regs->cr3);
    }
    auto read_ptr = [&](addr_t addr, addr_t& value) -> bool
    {
        vmi_reader_guard vmi(drakvuf);
        ctx.addr = addr;
        if (is32)
        {
            uint32_t v = 0;
            if (VMI_SUCCESS != vmi_read_32(vmi, &ctx, &v))
                return false;
            value = v;
            return true;
        }
        return VMI_SUCCESS == vmi_read_64(vmi, &ctx, &value);
    };
    auto read_32 = [&](addr_t addr, uint32_t& value) -> bool
    {
        vmi_reader_guard vmi(drakvuf);
        ctx.addr = addr;
        return VMI_SUCCESS == vmi_read_32(vmi, &ctx, &value);
    };
    std::string ip;
    int port = -1;
    auto read_sockaddr = [&](size_t offset) -> bool
    {
        if (offset >= input_length)
            return false;
        uint8_t buf[28] = {};   // sockaddr_in6, the largest an AFD socket has
        size_t got = 0;
        {
            vmi_reader_guard vmi(drakvuf);
            ctx.addr = input + offset;
            vmi_read(vmi, &ctx, std::min<size_t>(sizeof(buf), input_length - offset), buf, &got);
        }
        auto text = format_sockaddr(buf, got, false);
        return text && split_endpoint(*text, ip, port);
    };

    // The record is named after the request, not after the service
    drakvuf_trap_t trap = *info->trap;
    drakvuf_trap_info_t call_info = *info;
    call_info.trap = &trap;

    std::unique_lock<std::mutex> lock(s->afd_mtx);
    if (s->afd_bound.size() > 4096)
        s->afd_bound.clear();
    if (s->afd_peers.size() > 4096)
        s->afd_peers.clear();

    switch (code)
    {
        case IOCTL_AFD_BIND:
            // { ULONG ShareType; SOCKADDR Address; }
            if (!read_sockaddr(4))
                break;
            lock.unlock();
            afd_wait(s, info, key, { socket, ip, port }, true);
            trap.name = "AfdBind";
            fmt::print(s->format, "socketmon", drakvuf, &call_info,
                keyval("LocalIp", fmt::Estr(ip)),
                keyval("LocalPort", fmt::Nval(port))
            );
            break;
        case IOCTL_AFD_CONNECT:
        {
            // { BOOLEAN UseSAN; HANDLE Root; HANDLE Socket; SOCKADDR
            // RemoteAddress; }, each field pointer-aligned
            if (!read_sockaddr(3 * ptr_size))
                break;
            lock.unlock();
            auto connected = key;
            bool known = true;
            if (is_afd_connect_helper(drakvuf, info, handle))
            {
                addr_t named = 0;
                known = read_ptr(input + 2 * ptr_size, named) && named && is_afd_socket(s, drakvuf, info, named, &socket);
                connected.second = (uint64_t)named & ~3ULL;
            }
            if (known)
                afd_wait(s, info, connected, { socket, ip, port }, false);
            trap.name = "AfdConnect";
            fmt::print(s->format, "socketmon", drakvuf, &call_info,
                keyval("RemoteIp", fmt::Estr(ip)),
                keyval("RemotePort", fmt::Nval(port))
            );
            break;
        }
        case IOCTL_AFD_SUPER_CONNECT:
            // { BOOLEAN UseSAN; TRANSPORT_ADDRESS RemoteAddress; }, on the
            // socket itself: a LONG count, a USHORT length, the SOCKADDR. What
            // ConnectEx is to send at once is in the output buffer, not read.
            if (!read_sockaddr(10))
                break;
            lock.unlock();
            afd_wait(s, info, key, { socket, ip, port }, false);
            trap.name = "AfdConnect";
            fmt::print(s->format, "socketmon", drakvuf, &call_info,
                keyval("RemoteIp", fmt::Estr(ip)),
                keyval("RemotePort", fmt::Nval(port))
            );
            break;
        case IOCTL_AFD_START_LISTEN:
        {
            // { BOOLEAN UseSAN; ULONG Backlog; BOOLEAN UseDelayedAcceptance; }
            uint32_t backlog = 0;
            read_32(input + 4, backlog);
            auto bound = afd_find(s->afd_bound, key, socket);
            trap.name = "AfdListen";
            if (bound)
                fmt::print(s->format, "socketmon", drakvuf, &call_info,
                    keyval("LocalIp", fmt::Estr(bound->ip)),
                    keyval("LocalPort", fmt::Nval(bound->port)),
                    keyval("Backlog", fmt::Nval(backlog)),
                    unconfirmed(bound)
                );
            else
                fmt::print(s->format, "socketmon", drakvuf, &call_info,
                    keyval("Backlog", fmt::Nval(backlog))
                );
            break;
        }
        case IOCTL_AFD_SEND:
        {
            // { PAFD_WSABUF BufferArray; ULONG BufferCount; ULONG AfdFlags;
            // ULONG TdiFlags; }, AFD_WSABUF { ULONG len; PCHAR buf; }
            addr_t array = 0;
            uint32_t count = 0;
            if (!read_ptr(input, array) || !array || !read_32(input + ptr_size, count) || !count)
                break;
            uint64_t size = 0;
            uint32_t first_len = 0;
            addr_t first_buf = 0;
            for (uint32_t i = 0; i < count && i < AFD_SEND_MAX_BUFFERS; ++i)
            {
                const addr_t wsabuf = array + i * 2 * ptr_size;
                uint32_t len = 0;
                addr_t buf = 0;
                if (!read_32(wsabuf, len) || !read_ptr(wsabuf + ptr_size, buf))
                    break;
                if (i == 0)
                {
                    first_len = len;
                    first_buf = buf;
                }
                size += len;
            }
            std::vector<uint8_t> data(std::min<uint32_t>(first_len, AFD_SEND_MAX));
            size_t got = 0;
            if (first_buf && !data.empty())
            {
                vmi_reader_guard vmi(drakvuf);
                ctx.addr = first_buf;
                vmi_read(vmi, &ctx, data.size(), data.data(), &got);
            }
            data.resize(got);
            trap.name = "AfdSend";
            auto peer = afd_find(s->afd_peers, key, socket);
            const std::string rip = peer ? peer->ip : "";
            const int rport = peer ? peer->port : 0;
            if (is_text(data))
                fmt::print(s->format, "socketmon", drakvuf, &call_info,
                    keyval("RemoteIp", fmt::Estr(rip)),
                    keyval("RemotePort", fmt::Nval(rport)),
                    keyval("Size", fmt::Nval(size)),
                    keyval("Value", fmt::Estr(std::string(data.begin(), data.end()))),
                    unconfirmed(peer)
                );
            else
                fmt::print(s->format, "socketmon", drakvuf, &call_info,
                    keyval("RemoteIp", fmt::Estr(rip)),
                    keyval("RemotePort", fmt::Nval(rport)),
                    keyval("Size", fmt::Nval(size)),
                    keyval("Value", fmt::BinaryString(data.data(), data.size())),
                    unconfirmed(peer)
                );
            break;
        }
        default:
            break;
    }
    return VMI_EVENT_RESPONSE_NONE;
}

static void register_tcpip_trap( drakvuf_t drakvuf, json_object* tcpip_profile_json, const char* function_name,
    drakvuf_trap_t* trap,
    event_response_t(*hook_cb)( drakvuf_t drakvuf, drakvuf_trap_info_t* info ) )
{
    if ( !json_get_symbol_rva(drakvuf, tcpip_profile_json, function_name, &trap->breakpoint.rva) ) throw -1;

    trap->name = function_name;
    trap->cb   = hook_cb;
    trap->ttl  = drakvuf_get_limited_traps_ttl(drakvuf);

    if ( ! drakvuf_add_trap( drakvuf, trap ) ) throw -1;
}

static event_response_t usermode_hook_cb(drakvuf_t drakvuf, drakvuf_trap_info* info)
{
    hook_target_entry_t* target = (hook_target_entry_t*)info->trap->data;

    if (target->pid != info->attached_proc_data.pid)
        return VMI_EVENT_RESPONSE_NONE;

    socketmon* plugin = (socketmon*) target->plugin;

    if (target->target_name == "DnsQuery_W")
    {
        trap_DnsQuery_W_cb(drakvuf, info);
    }

    else if (target->target_name == "DnsQuery_A" || target->target_name == "DnsQuery_UTF8")
    {
        trap_DnsQuery_A_cb(drakvuf, info);
    }

    else if (target->target_name == "DnsQueryExA")
    {
        trap_DnsQueryExA_cb(drakvuf, info);
    }

    else if (target->target_name == "DnsQueryEx")
    {
        trap_DnsQueryEx_cb(drakvuf, info);
    }

    else if (target->target_name == "DnsQueryExW")
    {
        // One of the two: the other layout's name is somewhere else
        if (plugin->pm == VMI_PM_IA32E && !drakvuf_is_wow64(drakvuf, info))
            trap_DnsQueryExW_x64_cb(drakvuf, info);
        else
            trap_DnsQueryExW_x86_cb(drakvuf, info);
    }

    return VMI_EVENT_RESPONSE_NONE;
}

static void on_dll_discovered(drakvuf_t drakvuf, const std::string& dll_name, const dll_view_t* dll, void* extra)
{
    socketmon* plugin = (socketmon*)extra;

    plugin->wanted_hooks.visit_hooks_for(dll_name, [&](const auto& e)
    {
        if (!drakvuf_request_usermode_hook(drakvuf, dll, &e, usermode_hook_cb, plugin))
        {
            PRINT_DEBUG("Could not set hook on DNS userland function from dnsapi.dll\n");
        }
    });
}

static void on_dll_hooked(drakvuf_t drakvuf, const dll_view_t* dll, const std::vector<hook_target_view_t>& targets, void* extra)
{
    PRINT_DEBUG("[SOCKETMON] DLL hooked - done\n");
}

socketmon::socketmon(drakvuf_t drakvuf_, const socketmon_config* c, output_format_t output)
    : pluginex(drakvuf_, output)
    , format{output}
{
    if (!drakvuf_are_userhooks_supported(drakvuf))
    {
        PRINT_DEBUG("[SOCKETMON] Usermode hooking not supported.\n");
        return;
    }

    this->pm = drakvuf_get_page_mode(drakvuf);
    {
        vmi_lock_guard vmi(drakvuf);
        if (!vmi_get_windows_build_info(vmi, &this->build))
            throw -1;
    }

    if ( !c->tcpip_profile )
    {
        PRINT_DEBUG("Socketmon plugin requires the JSON debug info for tcpip.sys!\n");
        return;
    }

    if ( this->build.version == VMI_OS_WINDOWS_10 && this->pm != VMI_PM_IA32E )
    {
        PRINT_DEBUG("Socketmon plugin not supported on 32-bit Windows 10\n");
        throw -1;
    }

    const auto log = HookActions::empty();

    wanted_hooks.add_hook(plugin_target_config_entry_t ("dnsapi.dll", "DnsQuery_W", log, std::vector<std::unique_ptr<ArgumentPrinter>>()));
    wanted_hooks.add_hook(plugin_target_config_entry_t ("dnsapi.dll", "DnsQuery_A", log, std::vector<std::unique_ptr<ArgumentPrinter>>()));
    wanted_hooks.add_hook(plugin_target_config_entry_t ("dnsapi.dll", "DnsQuery_UTF8", log, std::vector<std::unique_ptr<ArgumentPrinter>>()));

    if (this->build.version == VMI_OS_WINDOWS_7)
    {
        wanted_hooks.add_hook(plugin_target_config_entry_t("dnsapi.dll", "DnsQueryExW", log, std::vector<std::unique_ptr<ArgumentPrinter>>()));
        wanted_hooks.add_hook(plugin_target_config_entry_t("dnsapi.dll", "DnsQueryA", log, std::vector<std::unique_ptr<ArgumentPrinter>>()));
    }

    if (this->build.version >= VMI_OS_WINDOWS_8)
    {
        wanted_hooks.add_hook(plugin_target_config_entry_t("dnsapi.dll", "DnsQueryEx", log, std::vector<std::unique_ptr<ArgumentPrinter>>()));
    }

    usermode_cb_registration reg =
    {
        .pre_cb = on_dll_discovered,
        .post_cb = on_dll_hooked,
        .extra = (void*)this
    };
    drakvuf_register_usermode_callback(drakvuf, &reg);

    json_object* tcpip_profile_json = json_object_from_file(c->tcpip_profile);
    if (!tcpip_profile_json)
    {
        PRINT_DEBUG("Socketmon plugin fails to load JSON debug info for tcpip.sys\n");
        throw -1;
    }

    event_response_t(*tcpe_cb)( drakvuf_t drakvuf, drakvuf_trap_info_t* info ) = tcp_tcb_cb;

    if (pm == VMI_PM_IA32E)
    {
        switch (this->build.version)
        {
            case VMI_OS_WINDOWS_8:
                // Tested on Windows 8.1 update 1 x64
                tcpe_cb = tcpe_win81_x64_cb;
                break;
            case VMI_OS_WINDOWS_10:
                if (this->build.buildnumber < 17134)
                    // Tested on Windows 10 x64 before 1803 and on WinServ 2016-1198
                    tcpe_cb = tcpe_win10_x64_cb;
                break;
            case VMI_OS_WINDOWS_7:
                break;
            default:
                PRINT_DEBUG("Socketmon plugin is not supported on %d %d", this->build.version, this->build.buildnumber);
                throw -1;
                break;
        }
    }
    else
    {
        // Tested on Windows 7 SP1 x86
        tcpe_cb = tcpe_x86_cb;
    }

    auto tcp_hook = tcpe_cb == tcp_tcb_cb ? "TcpCreateAndConnectTcbRateLimitComplete" : "TcpCreateAndConnectTcbComplete";

    register_tcpip_trap(drakvuf, tcpip_profile_json, tcp_hook, &this->tcpip_trap[0], tcpe_cb);
    register_tcpip_trap(drakvuf, tcpip_profile_json, "UdpSendMessages", &this->tcpip_trap[1], udp_send_cb);

    json_object_put(tcpip_profile_json);

    // AFD's requests: optional, the TCP and UDP hooks above stand without them
    if (drakvuf_get_kernel_symbol_rva(drakvuf, "NtDeviceIoControlFile", &this->afd_trap.breakpoint.rva) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "_OBJECT_HEADER", "Body", &this->object_header_body) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "_FILE_OBJECT", "DeviceObject", &this->file_object_device) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "_DEVICE_OBJECT", "DriverObject", &this->device_object_driver) &&
        drakvuf_get_kernel_struct_member_rva(drakvuf, "_DRIVER_OBJECT", "DriverName", &this->driver_object_name))
    {
        this->afd_trap.cb = afd_ioctl_cb;
        this->afd_trap.ttl = drakvuf_get_limited_traps_ttl(drakvuf);
        this->afd_trap.mt_safe = true;
        this->afd_hooked = drakvuf_add_trap(drakvuf, &this->afd_trap);
    }
    if (!this->afd_hooked)
        fprintf(stderr, "[SOCKETMON] Failed to hook NtDeviceIoControlFile, AFD binds, listens and sends are not recorded\n");
}

socketmon::~socketmon()
{
    stop();
}

bool socketmon::stop_impl()
{
    drakvuf_remove_trap(drakvuf, &this->tcpip_trap[0], nullptr);
    drakvuf_remove_trap(drakvuf, &this->tcpip_trap[1], nullptr);
    if (this->afd_hooked)
        drakvuf_remove_trap(drakvuf, &this->afd_trap, nullptr);
    destroy_all_traps();
    return drakvuf_stop_userhooks(drakvuf);
}
