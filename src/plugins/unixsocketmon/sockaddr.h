#ifndef UNIXSOCKETMON_SOCKADDR_H
#define UNIXSOCKETMON_SOCKADDR_H

#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <string>
#include <sys/socket.h>

// What the guest's kernel makes of an address a program hands to a call on a
// socket. The program writes the address, its family included.

#define UNIX_PATH_MAX   108

enum class address_use
{
    send,           // the destination of one message
    receive,        // where a message came from: the kernel wrote it
    connect,
    bind,
};

struct socket_address
{
    std::string ip;
    int port = -1;
    std::string path;       // Unix sockets, unix_path_string
    int unread_family = -1; // the address's, where it says no place
    bool given = false;     // false: the call goes on as if it had no address
};

static inline std::string ip_string(int family, const void* addr)
{
    char buf[INET6_ADDRSTRLEN] = {0};
    if (!inet_ntop(family, addr, buf, sizeof(buf)))
        return {};
    return buf;
}

/*
 * sun_path as a string. A pathname ends at its NUL: connect() is commonly
 * given the whole sizeof(struct sockaddr_un), with whatever was on the stack
 * after it. An abstract name starts with a NUL and is exactly as long as the
 * address says, NULs included, which are printed as '@' like ss(8) does.
 */
static inline std::string unix_path_string(const uint8_t* path, size_t len)
{
    if (!len)
        return {};
    if (path[0] != 0)
        return std::string((const char*)path, strnlen((const char*)path, len));
    std::string out = "@";
    for (size_t i = 1; i < len; i++)
        out += path[i] ? (char)path[i] : '@';
    return out;
}

/*
 * The family AF_UNSPEC (0) is not nothing. An IPv4 socket sends to such an
 * address as if it said AF_INET (udp_sendmsg, raw_sendmsg; TCP refuses it, in
 * tcp_sendmsg_fastopen) and is bound to it
 * (inet_bind, for programs older than the check); an IPv6 one takes it for
 * AF_INET6 if it is raw (rawv6_sendmsg) and for no address if not
 * (udpv6_sendmsg). connect() takes the peer away with it.
 */
static inline socket_address read_address(const uint8_t* address, size_t len, int socket_family, int socket_type, address_use use)
{
    socket_address out;
    if (len < sizeof(uint16_t))
        return out;

    uint16_t family = 0, port = 0;
    memcpy(&family, address, sizeof(family));
    if (len >= 4)
        memcpy(&port, address + 2, sizeof(port));

    int means = family;
    if (family == AF_UNSPEC && socket_family == AF_INET &&
        (use == address_use::bind || (use == address_use::send && socket_type != SOCK_STREAM)))
        means = AF_INET;
    else if (family == AF_UNSPEC && socket_family == AF_INET6 && use == address_use::send)
    {
        if (socket_type != SOCK_RAW)
            return out;
        means = AF_INET6;
    }

    out.given = true;
    if (means == AF_INET && len >= 8)
    {
        out.ip = ip_string(AF_INET, address + 4);
        out.port = ntohs(port);
    }
    else if (means == AF_INET6 && len >= 24)
    {
        out.ip = ip_string(AF_INET6, address + 8);
        out.port = ntohs(port);
    }
    else if (means == AF_LOCAL)
        out.path = unix_path_string(address + 2, len - 2);
    else
        out.unread_family = family;
    return out;
}

/*
 * Whether the address of a message is its other end although the socket has a
 * peer. It is for the sockets that send each message by itself (udp_sendmsg,
 * raw_sendmsg, unix_dgram_sendmsg), and one that arrived before the connect()
 * is from whoever its address says. A stream has the one peer; a Unix
 * SOCK_SEQPACKET socket drops the address (unix_seqpacket_sendmsg).
 */
static inline bool address_overrides_peer(int socket_family, int socket_type)
{
    return socket_type == SOCK_DGRAM || socket_type == SOCK_RAW || (socket_type == SOCK_SEQPACKET && socket_family != AF_LOCAL);
}

#endif
