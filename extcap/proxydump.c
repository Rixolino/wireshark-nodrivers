/* proxydump.c
 * proxydump is an extcap that captures TCP traffic through a local
 * SOCKS5 / HTTP CONNECT proxy listening on the loopback interface.
 *
 * Unlike the traditional capture path it needs neither the Npcap
 * driver nor administrator privileges: on Windows a standard user
 * process may open ordinary TCP sockets to 127.0.0.1 and to any
 * destination, whereas opening a raw socket, starting pktmon or
 * enabling an ETW session all require an elevated token.  The
 * traffic that is captured is exactly the traffic that applications
 * send through this proxy (for example a browser configured with a
 * SOCKS5 proxy of 127.0.0.1:<port>, or curl --socks5-hostname), so it
 * is not a promiscuous capture of other hosts' traffic.
 *
 * On Windows, unless --no-system-proxy is given, starting a capture
 * also points the per-user system proxy (HKCU Internet Settings,
 * no administrator rights needed) at this proxy, so browsers using
 * the system proxy (Chrome/Edge) route through it without any manual
 * configuration. The previous proxy values are saved under a
 * "Proxydump" subkey and restored when the capture stops (also via
 * the extcap postkill cleanup, because Wireshark terminates the
 * capture process on Windows).
 *
 * For every proxied connection proxydump synthesises the IP/TCP
 * packets (SYN/SYN-ACK/ACK handshake, data segments with correct
 * sequence numbers and checksums, FIN teardown) and writes them as
 * LINKTYPE_RAW packets to the extcap fifo, so the result dissects
 * like a normal capture in Wireshark.  UDP datagrams relayed with
 * SOCKS5 UDP ASSOCIATE (RFC 1928) are synthesised as IP/UDP packets
 * likewise, in a per-association relay thread.  Inbound TCP
 * connections accepted with SOCKS5 BIND are synthesised with a
 * remote-initiated handshake.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#define WS_LOG_DOMAIN "proxydump"

/* Include socket.h (and thus windows.h) first and drop the
 * "interface" macro it defines, so that extcap-base.h, which uses
 * "interface" as an identifier, can be included afterwards. */
#include <wsutil/socket.h>
#ifdef interface
#undef interface
#endif
#ifdef _WIN32
#include <wininet.h>
#endif
#ifdef HAVE_OPENSSL_MITM
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#ifdef _WIN32
#include <wincrypt.h>
/* wincrypt.h defines X509_NAME as a macro, hiding the OpenSSL type. */
#undef X509_NAME
#endif
#endif

#include <extcap/extcap-base.h>

#include <wsutil/cmdarg_err.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/strtoi.h>
#include <wsutil/ws_pipe.h>
#include <wsutil/socket.h>
#include <wsutil/wslog.h>
#include <wsutil/pint.h>
#include <writecap/pcapio.h>
#include <app/application_flavor.h>

#include <glib.h>
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#ifndef SHUT_WR
#ifdef _WIN32
#define SHUT_WR SD_SEND
#else
#define SHUT_WR 1
#endif
#endif

#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

#define PROXYDUMP_EXTCAP_INTERFACE "proxydump"
#define PROXYDUMP_VERSION_MAJOR "1"
#define PROXYDUMP_VERSION_MINOR "0"
#define PROXYDUMP_VERSION_RELEASE "0"

/* LINKTYPE_RAW: packets start with the IP header. */
#define PROXYDUMP_DLT 101
#define PROXYDUMP_DEFAULT_PORT 1080
#define PROXYDUMP_DEFAULT_BIND "127.0.0.1"
#define PROXYDUMP_SNAPLEN 65535
#define PROXYDUMP_SEGMENT_SIZE 1460
#define PROXYDUMP_IO_SIZE 16384
#define PROXYDUMP_MAX_HEADER 16384
/* Stop reading from a side whose output queue grows beyond this. */
#define PROXYDUMP_MAX_QUEUE 262144

/* TCP flags */
#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10

enum {
    EXTCAP_BASE_OPTIONS_ENUM,
    OPT_HELP,
    OPT_VERSION,
    OPT_PORT,
    OPT_BIND,
    OPT_NO_SYSTEM_PROXY,
    OPT_NO_MITM
};

static const struct ws_option longopts[] = {
    EXTCAP_BASE_OPTIONS,
    { "help",    ws_no_argument,       NULL, OPT_HELP },
    { "version", ws_no_argument,       NULL, OPT_VERSION },
    { "port",    ws_required_argument, NULL, OPT_PORT },
    { "bind",    ws_required_argument, NULL, OPT_BIND },
    { "no-system-proxy", ws_no_argument, NULL, OPT_NO_SYSTEM_PROXY },
    { "no-mitm", ws_no_argument, NULL, OPT_NO_MITM },
    { 0, 0, 0, 0 }
};

typedef enum {
    CONN_GREETING,   /* waiting for SOCKS5 greeting or HTTP CONNECT */
    CONN_REQUEST,    /* SOCKS5 greeting consumed, waiting for the request */
    CONN_CONNECTING, /* upstream connect() in progress */
    CONN_RELAY,      /* established, relaying data */
    CONN_UDP_ASSOC,  /* UDP ASSOCIATE established, control conn held open */
    CONN_BIND_WAIT,  /* BIND listener waiting for an inbound connection */
    CONN_FAILED      /* reply queued, close once flushed */
} conn_state_t;

/* One UDP destination reached through a UDP ASSOCIATE relay. */
typedef struct udp_flow {
    struct sockaddr_storage client_addr; /* UDP client endpoint */
    socklen_t               client_len;
    socket_handle_t         upstream;    /* connected UDP socket to the destination */
    struct sockaddr_storage dest_addr;
    socklen_t               dest_len;
    char                    dest_host[256];
    uint16_t                dest_port;
    uint16_t                ip_id;
    struct udp_flow        *next;
} udp_flow_t;

/*
 * A SOCKS5 UDP ASSOCIATE association: a UDP relay socket plus the
 * per-destination flows created from the datagrams arriving on it.
 * Owned and freed by its relay thread; the TCP control connection
 * only signals it to stop (see conn_free).
 */
typedef struct udp_assoc {
    socket_handle_t relay_sock; /* UDP socket clients send datagrams to */
    volatile gint   stop;       /* set when the TCP control conn closes */
    udp_flow_t     *flows;
} udp_assoc_t;

typedef struct conn {
    socket_handle_t client_sock;
    socket_handle_t upstream_sock;
    socket_handle_t bind_sock; /* BIND listener while CONN_BIND_WAIT */

    conn_state_t state;
    bool http_mode;

    /* Handshake staging buffer (client -> us, not yet relayed). */
    GByteArray *inbuf;

    /* Queues of bytes still to send, with consumed offsets. */
    GByteArray *to_client;
    gsize to_client_off;
    GByteArray *to_upstream;
    gsize to_upstream_off;

    bool client_eof;
    bool upstream_eof;
    bool upstream_shutdown; /* shutdown(SHUT_WR) already done */
    bool client_shutdown;
    bool dead;
    bool is_bind;          /* arrived via SOCKS5 BIND accept */
    bool handed_off;       /* owned by a relay thread (CONNECT conns) */
    bool handoff_failed;   /* thread creation failed once */
    bool mitm_disabled;    /* CONNECT data was pipelined; tunnel only */

    char     target_host[256]; /* CONNECT destination, for MITM certs */
    uint16_t target_port;

    udp_assoc_t *udp_assoc; /* non-NULL in CONN_UDP_ASSOC state */

    /* Endpoint addresses, as seen on the upstream socket. */
    struct sockaddr_storage local_addr;  /* our address towards the server */
    struct sockaddr_storage remote_addr; /* the server */

    /* Synthesised TCP state. */
    uint32_t client_seq; /* next seq, client -> server */
    uint32_t server_seq; /* next seq, server -> client */
    uint16_t ip_id;
} conn_t;

static ws_cwstream *dump_fp;
static uint64_t dump_bytes_written;
static int dump_err;
/* Serialises pcapng writes between the TCP loop and UDP relay threads. */
static GMutex dump_mutex;
/* Listen address of the running capture (for UDP ASSOCIATE relays). */
static const char *proxy_listen_addr;

static void
help(extcap_parameters *extcap_conf)
{
    extcap_help_print(extcap_conf);
}

static int
list_config(const char *interface)
{
    unsigned inc = 0;

    if (!interface) {
        ws_warning("No interface specified.");
        return EXIT_FAILURE;
    }
    if (g_strcmp0(interface, PROXYDUMP_EXTCAP_INTERFACE)) {
        ws_warning("Interface must be %s", PROXYDUMP_EXTCAP_INTERFACE);
        return EXIT_FAILURE;
    }

    printf("arg {number=%u}{call=--port}{display=Proxy listen port}"
        "{type=unsigned}{range=1,65535}{default=%u}"
        "{tooltip=Loopback port applications use as their SOCKS5/HTTP proxy}"
        "{group=Capture}\n", inc++, PROXYDUMP_DEFAULT_PORT);
    printf("arg {number=%u}{call=--bind}{display=Listen address}"
        "{type=string}{default=%s}"
        "{tooltip=Address to listen on. Loopback only is recommended}"
        "{group=Capture}\n", inc++, PROXYDUMP_DEFAULT_BIND);
    printf("arg {number=%u}{call=--no-system-proxy}"
        "{display=Don't change Windows proxy settings}"
        "{type=boolflag}{default=false}"
        "{tooltip=By default, while capturing, the per-user Windows proxy is pointed at this proxy (no administrator rights needed) and restored afterwards. Check to leave the system settings untouched}"
        "{group=Capture}\n", inc++);
    printf("arg {number=%u}{call=--no-mitm}"
        "{display=Don't decrypt HTTPS (no MITM)}"
        "{type=boolflag}{default=false}"
        "{tooltip=By default HTTPS is intercepted (MITM) with a per-user CA generated on first use, so decrypted HTTP requests are visible in the capture; the CA is installed in the CurrentUser Root store. Check to tunnel TLS opaquely instead}"
        "{group=Capture}\n", inc++);

    extcap_config_debug(&inc);
    return EXIT_SUCCESS;
}

/* ---------------------------------------------------------------- */
/* Small socket helpers                                              */
/* ---------------------------------------------------------------- */

#ifdef _WIN32
#define sock_errno() WSAGetLastError()
#define ERR_WOULDBLOCK WSAEWOULDBLOCK
#define ERR_INPROGRESS WSAEINPROGRESS
#define ERR_CONNREFUSED WSAECONNREFUSED
#else
#define sock_errno() errno
#define ERR_WOULDBLOCK EAGAIN
#define ERR_INPROGRESS EINPROGRESS
#define ERR_CONNREFUSED ECONNREFUSED
#endif

static bool
sock_would_block(void)
{
    int err = sock_errno();
    return err == ERR_WOULDBLOCK || err == ERR_INPROGRESS;
}

static bool
set_nonblocking(socket_handle_t sock)
{
#ifdef _WIN32
    unsigned long nonblocking = 1;
    return ioctlsocket(sock, FIONBIO, &nonblocking) == 0;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0)
        return false;
    return fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

static void
set_blocking(socket_handle_t sock)
{
#ifdef _WIN32
    unsigned long blocking = 0;
    ioctlsocket(sock, FIONBIO, &blocking);
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags >= 0)
        fcntl(sock, F_SETFL, flags & ~O_NONBLOCK);
#endif
}

static void
queue_bytes(GByteArray *queue, gsize *off, const uint8_t *data, gsize len)
{
    if (*off > 0) {
        /* Drop the already-sent prefix so the queue stays small. */
        gsize remaining = queue->len - *off;
        if (remaining > 0)
            memmove(queue->data, queue->data + *off, remaining);
        g_byte_array_set_size(queue, (guint)remaining);
        *off = 0;
    }
    g_byte_array_append(queue, data, (guint)len);
}

static gsize
queue_pending(const GByteArray *queue, gsize off)
{
    return queue->len - off;
}

/* Try to send queued bytes; returns false on a hard error. */
static bool
flush_queue(socket_handle_t sock, GByteArray *queue, gsize *off)
{
    while (queue_pending(queue, *off) > 0) {
        int sent = send(sock, (const char *)queue->data + *off,
                        (int)queue_pending(queue, *off), 0);
        if (sent > 0) {
            *off += (gsize)sent;
            continue;
        }
        if (sent == 0)
            return true;
        if (sock_would_block())
            return true;
        return false;
    }
    g_byte_array_set_size(queue, 0);
    *off = 0;
    return true;
}

/* ---------------------------------------------------------------- */
/* Synthesised IP/TCP packets                                        */
/* ---------------------------------------------------------------- */

static uint32_t
cksum_add(uint32_t sum, const uint8_t *data, gsize len)
{
    while (len >= 2) {
        sum += ((uint32_t)data[0] << 8) | data[1];
        data += 2;
        len -= 2;
    }
    if (len == 1)
        sum += (uint32_t)data[0] << 8;
    return sum;
}

static uint16_t
cksum_finish(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static void
addr_to_bytes(const struct sockaddr_storage *addr, uint8_t *buf16, uint16_t *port)
{
    memset(buf16, 0, 16);
    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        memcpy(buf16, &sin->sin_addr, 4);
        *port = ntohs(sin->sin_port);
    } else {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        memcpy(buf16, &sin6->sin6_addr, 16);
        *port = ntohs(sin6->sin6_port);
    }
}

/*
 * Build one IP/TCP packet and write it to the pcapng fifo.
 * src/dst are the endpoints as seen on the upstream socket, so the
 * client side appears with this host's real address and the
 * ephemeral port instead of 127.0.0.1.
 */
static bool
emit_tcp(conn_t *conn, bool outbound,
         const struct sockaddr_storage *src, const struct sockaddr_storage *dst,
         uint32_t seq, uint32_t ack, uint8_t flags,
         const uint8_t *payload, uint32_t payload_len)
{
    const bool is_v4 = (src->ss_family == AF_INET);
    const uint32_t ip_hlen = is_v4 ? 20 : 40;
    const uint32_t tcp_hlen = 20;
    uint32_t total_len = ip_hlen + tcp_hlen + payload_len;
    uint8_t *pkt = g_try_new0(uint8_t, total_len);
    uint8_t srcb[16], dstb[16];
    uint16_t sport, dport;
    uint32_t sum;
    int64_t now_us;
    bool ok;

    if (pkt == NULL)
        return false;
    addr_to_bytes(src, srcb, &sport);
    addr_to_bytes(dst, dstb, &dport);

    uint8_t *ip = pkt;
    if (is_v4) {
        ip[0] = 0x45; /* version 4, IHL 5 */
        ip[1] = 0;    /* DSCP/ECN */
        phtonu16(ip + 2, (uint16_t)total_len);
        phtonu16(ip + 4, conn->ip_id++);
        phtonu16(ip + 6, 0x4000); /* DF set, no fragment offset */
        ip[8] = 64;               /* TTL */
        ip[9] = 6;                /* TCP */
        memcpy(ip + 12, srcb, 4);
        memcpy(ip + 16, dstb, 4);
        phtonu16(ip + 10, cksum_finish(cksum_add(0, ip, 20)));
    } else {
        ip[0] = 0x60; /* version 6 */
        phtonu16(ip + 4, (uint16_t)(tcp_hlen + payload_len));
        ip[6] = 6; /* next header: TCP */
        ip[7] = 64; /* hop limit */
        memcpy(ip + 8, srcb, 16);
        memcpy(ip + 24, dstb, 16);
    }

    uint8_t *tcp = ip + ip_hlen;
    phtonu16(tcp + 0, sport);
    phtonu16(tcp + 2, dport);
    phtonu32(tcp + 4, seq);
    phtonu32(tcp + 8, ack);
    tcp[12] = 5 << 4; /* data offset, no options */
    tcp[13] = flags;
    phtonu16(tcp + 14, 65535); /* window */
    /* checksum and urgent pointer stay zero for now */
    if (payload_len > 0)
        memcpy(tcp + tcp_hlen, payload, payload_len);

    /* TCP checksum with the pseudo-header. */
    sum = 0;
    if (is_v4) {
        sum = cksum_add(sum, srcb, 4);
        sum = cksum_add(sum, dstb, 4);
        sum += 6;
        sum += (uint16_t)(tcp_hlen + payload_len);
    } else {
        sum = cksum_add(sum, srcb, 16);
        sum = cksum_add(sum, dstb, 16);
        sum += (uint16_t)(tcp_hlen + payload_len);
        sum += 6;
    }
    sum = cksum_add(sum, tcp, tcp_hlen + payload_len);
    phtonu16(tcp + 16, cksum_finish(sum));

    now_us = g_get_real_time();
    /* IDB tsresol is 6 (microseconds), so ts_mul must be 10^6:
     * the writer computes timestamp = sec * ts_mul + usec. */
    g_mutex_lock(&dump_mutex);
    ok = pcapng_write_enhanced_packet_block(dump_fp, NULL,
                                            (time_t)(now_us / 1000000),
                                            (uint32_t)(now_us % 1000000),
                                            total_len, total_len, 0, 1000000,
                                            pkt, outbound ? 1 : 0,
                                            NULL, 0,
                                            &dump_bytes_written, &dump_err);
    if (ok)
        ws_cwstream_flush(dump_fp, &dump_err);
    g_mutex_unlock(&dump_mutex);
    g_free(pkt);
    return ok;
}

/* client -> server segment (outbound on the real interface) */
static bool
emit_client_data(conn_t *conn, uint8_t flags, const uint8_t *data, uint32_t len)
{
    return emit_tcp(conn, true, &conn->local_addr, &conn->remote_addr,
                    conn->client_seq, conn->server_seq, flags, data, len);
}

/* server -> client segment (inbound) */
static bool
emit_server_data(conn_t *conn, uint8_t flags, const uint8_t *data, uint32_t len)
{
    return emit_tcp(conn, false, &conn->remote_addr, &conn->local_addr,
                    conn->server_seq, conn->client_seq, flags, data, len);
}

/* Emit payload in MTU-sized segments, per the relay direction. */
static void
emit_payload(conn_t *conn, bool from_client, const uint8_t *data, uint32_t len)
{
    while (len > 0) {
        uint32_t chunk = len > PROXYDUMP_SEGMENT_SIZE ?
            PROXYDUMP_SEGMENT_SIZE : len;
        uint8_t flags = TCP_PSH | TCP_ACK;
        if (from_client) {
            emit_client_data(conn, flags, data, chunk);
            conn->client_seq += chunk;
        } else {
            emit_server_data(conn, flags, data, chunk);
            conn->server_seq += chunk;
        }
        data += chunk;
        len -= chunk;
    }
}

/*
 * Build one IP/UDP packet and write it to the pcapng fifo.  Used for
 * datagrams relayed through SOCKS5 UDP ASSOCIATE.  Returns false
 * (packet skipped, relaying unaffected) for mixed-family endpoints
 * or payloads that do not fit in one IP packet.
 */
static bool
emit_udp(bool outbound,
         const struct sockaddr_storage *src, const struct sockaddr_storage *dst,
         uint16_t ip_id,
         const uint8_t *payload, uint32_t payload_len)
{
    const bool is_v4 = (src->ss_family == AF_INET);
    const uint32_t ip_hlen = is_v4 ? 20 : 40;
    const uint32_t udp_hlen = 8;
    uint32_t total_len = ip_hlen + udp_hlen + payload_len;
    uint8_t *pkt;
    uint8_t srcb[16], dstb[16];
    uint16_t sport, dport;
    uint32_t sum;
    uint16_t csum;
    int64_t now_us;
    bool ok;

    if (dst->ss_family != src->ss_family)
        return false;
    if (total_len > 65535)
        return false;
    if (dump_fp == NULL)
        return false;

    pkt = g_try_new0(uint8_t, total_len);
    if (pkt == NULL)
        return false;
    addr_to_bytes(src, srcb, &sport);
    addr_to_bytes(dst, dstb, &dport);

    uint8_t *ip = pkt;
    if (is_v4) {
        ip[0] = 0x45; /* version 4, IHL 5 */
        ip[1] = 0;
        phtonu16(ip + 2, (uint16_t)total_len);
        phtonu16(ip + 4, ip_id);
        phtonu16(ip + 6, 0x4000); /* DF set, no fragment offset */
        ip[8] = 64;               /* TTL */
        ip[9] = 17;               /* UDP */
        memcpy(ip + 12, srcb, 4);
        memcpy(ip + 16, dstb, 4);
        phtonu16(ip + 10, cksum_finish(cksum_add(0, ip, 20)));
    } else {
        ip[0] = 0x60; /* version 6 */
        phtonu16(ip + 4, (uint16_t)(udp_hlen + payload_len));
        ip[6] = 17; /* next header: UDP */
        ip[7] = 64; /* hop limit */
        memcpy(ip + 8, srcb, 16);
        memcpy(ip + 24, dstb, 16);
    }

    uint8_t *udp = ip + ip_hlen;
    phtonu16(udp + 0, sport);
    phtonu16(udp + 2, dport);
    phtonu16(udp + 4, (uint16_t)(udp_hlen + payload_len));
    /* checksum stays zero for now */
    if (payload_len > 0)
        memcpy(udp + udp_hlen, payload, payload_len);

    /* UDP checksum with the pseudo-header (0 is transmitted as all-ones). */
    sum = 0;
    if (is_v4) {
        sum = cksum_add(sum, srcb, 4);
        sum = cksum_add(sum, dstb, 4);
        sum += 17;
        sum += (uint16_t)(udp_hlen + payload_len);
    } else {
        sum = cksum_add(sum, srcb, 16);
        sum = cksum_add(sum, dstb, 16);
        sum += (uint16_t)(udp_hlen + payload_len);
        sum += 17;
    }
    sum = cksum_add(sum, udp, udp_hlen + payload_len);
    csum = cksum_finish(sum);
    phtonu16(udp + 6, csum != 0 ? csum : 0xffff);

    now_us = g_get_real_time();
    g_mutex_lock(&dump_mutex);
    ok = pcapng_write_enhanced_packet_block(dump_fp, NULL,
                                            (time_t)(now_us / 1000000),
                                            (uint32_t)(now_us % 1000000),
                                            total_len, total_len, 0, 1000000,
                                            pkt, outbound ? 1 : 0,
                                            NULL, 0,
                                            &dump_bytes_written, &dump_err);
    if (ok)
        ws_cwstream_flush(dump_fp, &dump_err);
    g_mutex_unlock(&dump_mutex);
    g_free(pkt);
    return ok;
}

/* ---------------------------------------------------------------- */
/* Connection handling                                               */
/* ---------------------------------------------------------------- */

static conn_t *
conn_new(socket_handle_t client_sock)
{
    conn_t *conn = g_new0(conn_t, 1);

    conn->client_sock = client_sock;
    conn->upstream_sock = INVALID_SOCKET;
    conn->bind_sock = INVALID_SOCKET;
    conn->state = CONN_GREETING;
    conn->inbuf = g_byte_array_new();
    conn->to_client = g_byte_array_new();
    conn->to_upstream = g_byte_array_new();
    /* Random initial sequence numbers, like a real TCP stack. */
    conn->client_seq = (uint32_t)g_random_int();
    conn->server_seq = (uint32_t)g_random_int();
    return conn;
}

static void
conn_free(conn_t *conn)
{
    if (conn->udp_assoc != NULL) {
        /* The relay thread owns the association and frees it. */
        g_atomic_int_set(&conn->udp_assoc->stop, 1);
        conn->udp_assoc = NULL;
    }
    if (conn->client_sock != INVALID_SOCKET)
        closesocket(conn->client_sock);
    if (conn->upstream_sock != INVALID_SOCKET)
        closesocket(conn->upstream_sock);
    if (conn->bind_sock != INVALID_SOCKET)
        closesocket(conn->bind_sock);
    g_byte_array_free(conn->inbuf, true);
    g_byte_array_free(conn->to_client, true);
    g_byte_array_free(conn->to_upstream, true);
    g_free(conn);
}

/* Remember our own address/port towards the server, SYN first. */
static void
conn_fill_local_addr(conn_t *conn)
{
    socklen_t len = sizeof(conn->local_addr);

    memset(&conn->local_addr, 0, sizeof(conn->local_addr));
    if (getsockname(conn->upstream_sock,
                    (struct sockaddr *)&conn->local_addr, &len) != 0) {
        /* Fall back to the loopback address of the same family. */
        if (conn->remote_addr.ss_family == AF_INET6)
            inet_pton(AF_INET6, "::1",
                      &((struct sockaddr_in6 *)&conn->local_addr)->sin6_addr);
        else
            inet_pton(AF_INET, "127.0.0.1",
                      &((struct sockaddr_in *)&conn->local_addr)->sin_addr);
        conn->local_addr.ss_family = conn->remote_addr.ss_family;
    }
}

static void
conn_socks_reply(conn_t *conn, uint8_t rep)
{
    uint8_t reply[22]; /* worst case: IPv6 reply is 4 + 16 + 2 bytes */
    uint8_t addr[16];
    uint16_t port;
    gsize reply_len;

    if (rep == 0) {
        /* Report the address the client can reach us at.  port is
         * in host order here, so store it in network order. */
        uint16_t port_be;
        addr_to_bytes(&conn->local_addr, addr, &port);
        port_be = htons(port);
        if (conn->local_addr.ss_family == AF_INET) {
            reply[0] = 5; reply[1] = rep; reply[2] = 0; reply[3] = 1;
            memcpy(reply + 4, addr, 4);
            memcpy(reply + 8, &port_be, 2);
            reply_len = 10;
        } else {
            reply[0] = 5; reply[1] = rep; reply[2] = 0; reply[3] = 4;
            memcpy(reply + 4, addr, 16);
            memcpy(reply + 20, &port_be, 2);
            reply_len = 22;
        }
    } else {
        reply[0] = 5; reply[1] = rep; reply[2] = 0; reply[3] = 1;
        memset(reply + 4, 0, 4);
        reply[8] = reply[9] = 0;
        reply_len = 10;
    }
    queue_bytes(conn->to_client, &conn->to_client_off, reply, reply_len);
}

static void
conn_http_reply(conn_t *conn, bool ok)
{
    static const char ok_reply[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
    static const char fail_reply[] =
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
    const char *reply = ok ? ok_reply : fail_reply;

    queue_bytes(conn->to_client, &conn->to_client_off,
                (const uint8_t *)reply, strlen(reply));
}

/*
 * Start connecting to conn->remote_addr (already resolved).
 * Leaves the socket non-blocking in CONN_CONNECTING, or moves
 * straight to CONN_RELAY/failed handling on immediate completion.
 */
static void
conn_start_connect(conn_t *conn)
{
    int family = conn->remote_addr.ss_family == AF_INET6 ? AF_INET6 : AF_INET;
    socklen_t addrlen = family == AF_INET6 ?
        sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);

    conn->upstream_sock = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (conn->upstream_sock == INVALID_SOCKET) {
        conn->state = CONN_FAILED;
        if (conn->http_mode)
            conn_http_reply(conn, false);
        else
            conn_socks_reply(conn, 4);
        return;
    }
    set_nonblocking(conn->upstream_sock);

    /* Bind an ephemeral port first so that getsockname() reports
     * the real local endpoint once connect() has been initiated. */
    memset(&conn->local_addr, 0, sizeof(conn->local_addr));
    conn->local_addr.ss_family = family;
    if (family == AF_INET6)
        ((struct sockaddr_in6 *)&conn->local_addr)->sin6_addr = in6addr_any;
    if (bind(conn->upstream_sock, (struct sockaddr *)&conn->local_addr,
             (socklen_t)addrlen) != 0) {
        closesocket(conn->upstream_sock);
        conn->upstream_sock = INVALID_SOCKET;
        conn->state = CONN_FAILED;
        if (conn->http_mode)
            conn_http_reply(conn, false);
        else
            conn_socks_reply(conn, 4);
        return;
    }

    int connect_result = connect(conn->upstream_sock,
                                 (struct sockaddr *)&conn->remote_addr, addrlen);
    int connect_err = sock_errno();
    conn_fill_local_addr(conn);

    /* The SYN the client stack would have sent. */
    emit_client_data(conn, TCP_SYN, NULL, 0);
    conn->client_seq += 1;

    if (connect_result == 0) {
        /* Connected immediately: finish the handshake inline. */
        emit_server_data(conn, TCP_SYN | TCP_ACK, NULL, 0);
        conn->server_seq += 1;
        emit_client_data(conn, TCP_ACK, NULL, 0);
        conn->state = CONN_RELAY;
        if (conn->http_mode)
            conn_http_reply(conn, true);
        else
            conn_socks_reply(conn, 0);
        if (conn->inbuf->len > 0) {
            conn->mitm_disabled = true; /* pipelined bytes go out raw */
            emit_payload(conn, true, conn->inbuf->data, conn->inbuf->len);
            queue_bytes(conn->to_upstream, &conn->to_upstream_off,
                        conn->inbuf->data, conn->inbuf->len);
            g_byte_array_set_size(conn->inbuf, 0);
        }
        return;
    }
    if (connect_result != 0 && (connect_err == ERR_WOULDBLOCK ||
                                connect_err == ERR_INPROGRESS)) {
        conn->state = CONN_CONNECTING;
        return;
    }

    /* Immediate failure (e.g. ECONNREFUSED). */
    emit_server_data(conn, TCP_RST | TCP_ACK, NULL, 0);
    closesocket(conn->upstream_sock);
    conn->upstream_sock = INVALID_SOCKET;
    conn->state = CONN_FAILED;
    if (conn->http_mode)
        conn_http_reply(conn, false);
    else
        conn_socks_reply(conn, connect_err == ERR_CONNREFUSED ? 5 : 4);
}

/* Finish a pending connect whose socket became writable. */
static void
conn_finish_connect(conn_t *conn)
{
    int err = 0;
    socklen_t len = sizeof(err);

    if (getsockopt(conn->upstream_sock, SOL_SOCKET, SO_ERROR,
                   (char *)&err, &len) != 0 || err != 0) {
        /* RST answering our SYN, then the SOCKS/HTTP failure reply. */
        conn_fill_local_addr(conn);
        emit_server_data(conn, TCP_RST | TCP_ACK, NULL, 0);
        closesocket(conn->upstream_sock);
        conn->upstream_sock = INVALID_SOCKET;
        conn->state = CONN_FAILED;
#ifdef _WIN32
        if (conn->http_mode)
            conn_http_reply(conn, false);
        else
            conn_socks_reply(conn, err == WSAECONNREFUSED ? 5 : 4);
#else
        if (conn->http_mode)
            conn_http_reply(conn, false);
        else
            conn_socks_reply(conn, err == ECONNREFUSED ? 5 : 4);
#endif
        return;
    }

    conn_fill_local_addr(conn);
    emit_server_data(conn, TCP_SYN | TCP_ACK, NULL, 0);
    conn->server_seq += 1;
    emit_client_data(conn, TCP_ACK, NULL, 0);
    conn->state = CONN_RELAY;
    if (conn->http_mode)
        conn_http_reply(conn, true);
    else
        conn_socks_reply(conn, 0);

    /* Data that arrived together with the request becomes the
     * first payload segment in each direction. */
    if (conn->inbuf->len > 0) {
        emit_payload(conn, true, conn->inbuf->data, conn->inbuf->len);
        queue_bytes(conn->to_upstream, &conn->to_upstream_off,
                    conn->inbuf->data, conn->inbuf->len);
        g_byte_array_set_size(conn->inbuf, 0);
    }
}

/* Defined with the listener code below; used for BIND listeners. */
static bool setup_listener(const char *bind_addr, uint16_t port, socket_handle_t *out);

/*
 * SOCKS5 BIND (RFC 1928, section 4): listen for an inbound TCP
 * connection (active FTP, IRC DCC, ...).  The first reply carries
 * the listen address; when a peer connects, a second reply carries
 * the peer address and relaying starts in both directions.
 */
static bool
conn_bind_begin(conn_t *conn)
{
    struct sockaddr_storage bound;
    socklen_t bound_len = sizeof(bound);
    uint8_t addrbytes[16];
    uint16_t bind_port;

    if (!setup_listener(proxy_listen_addr != NULL ? proxy_listen_addr : "127.0.0.1",
                        0, &conn->bind_sock))
        return false;

    memset(&bound, 0, sizeof(bound));
    if (getsockname(conn->bind_sock, (struct sockaddr *)&bound, &bound_len) != 0) {
        closesocket(conn->bind_sock);
        conn->bind_sock = INVALID_SOCKET;
        return false;
    }
    conn->local_addr = bound;
    conn_socks_reply(conn, 0); /* first reply: BND.ADDR/PORT = listen address */
    conn->state = CONN_BIND_WAIT;

    addr_to_bytes(&bound, addrbytes, &bind_port);
    ws_debug("BIND waiting for inbound connection on port %u", (unsigned)bind_port);
    return true;
}

static void
conn_bind_accept(conn_t *conn)
{
    socklen_t len = sizeof(conn->remote_addr);

    conn->is_bind = true;
    struct sockaddr_storage save_local;

    memset(&conn->remote_addr, 0, sizeof(conn->remote_addr));
    conn->upstream_sock = accept(conn->bind_sock,
                                 (struct sockaddr *)&conn->remote_addr, &len);
    if (conn->upstream_sock == INVALID_SOCKET) {
        if (!sock_would_block())
            conn->dead = true;
        return;
    }
    set_nonblocking(conn->upstream_sock);
    closesocket(conn->bind_sock);
    conn->bind_sock = INVALID_SOCKET;
    conn_fill_local_addr(conn);

    /* Inbound handshake: the remote endpoint initiates the flow. */
    emit_server_data(conn, TCP_SYN, NULL, 0);
    conn->server_seq += 1;
    emit_client_data(conn, TCP_SYN | TCP_ACK, NULL, 0);
    conn->client_seq += 1;
    emit_server_data(conn, TCP_ACK, NULL, 0);

    /* Second reply: BND.ADDR/PORT is the connected peer. */
    save_local = conn->local_addr;
    conn->local_addr = conn->remote_addr;
    conn_socks_reply(conn, 0);
    conn->local_addr = save_local;

    g_byte_array_set_size(conn->inbuf, 0);
    conn->state = CONN_RELAY;
}

/* ---------------------------------------------------------------- */
/* HTTPS interception (MITM), when built with OpenSSL                */
/* ---------------------------------------------------------------- */

/*
 * For CONNECT conns whose client starts a TLS handshake, terminate
 * TLS on both sides in a dedicated relay thread: the browser (or
 * other client) talks to a leaf certificate for the target host,
 * signed by a per-user CA that proxydump generates on first use
 * and installs into the CurrentUser Root store (no administrator
 * rights).  The decrypted plaintext is relayed between the two TLS
 * sessions and emitted as the captured payload, so HTTP requests
 * (GET/POST/...) - and any other plaintext protocol inside TLS -
 * dissect in Wireshark exactly like a plaintext capture.
 * Protocols that upgrade from plaintext with STARTTLS (SMTP,
 * IMAP, POP3, FTP, NNTP, XMPP, PostgreSQL) are detected mid-stream
 * and upgraded the same way.  Other CONNECT conns are handed to
 * the same relay thread and tunnelled opaquely.
 */
#ifdef HAVE_OPENSSL_MITM

static X509 *mitm_ca_cert;
static EVP_PKEY *mitm_ca_key;
static SSL_CTX *mitm_upstream_ctx;
static GHashTable *mitm_leaf_cache; /* host -> SSL_CTX (leaf) */
static GMutex mitm_leaf_lock;
static bool mitm_ready;

static EVP_PKEY *
mitm_make_rsa_key(void)
{
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY *key = NULL;

    if (kctx == NULL)
        return NULL;
    if (EVP_PKEY_keygen_init(kctx) > 0 &&
        EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) > 0)
        EVP_PKEY_keygen(kctx, &key);
    EVP_PKEY_CTX_free(kctx);
    return key;
}

static void
mitm_add_ext(X509 *cert, X509V3_CTX *ctx, int nid, const char *value)
{
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, ctx, nid, (char *)value);

    if (ext != NULL) {
        X509_add_ext(cert, ext, -1);
        X509_EXTENSION_free(ext);
    }
}

static X509 *
mitm_make_cert(EVP_PKEY *subject_key, const char *cn, bool is_ca,
               X509 *issuer_cert, EVP_PKEY *issuer_key,
               const char *san_value, long days)
{
    X509 *cert = X509_new();
    X509V3_CTX ext_ctx;
    long serial;

    if (cert == NULL)
        return NULL;
    X509_set_version(cert, 2);
    serial = (long)(g_random_int() & 0x3fffffff) + 1;
    if (ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(cert), 0) == NULL ||
        X509_gmtime_adj(X509_getm_notAfter(cert), days * 86400L) == NULL ||
        X509_set_pubkey(cert, subject_key) != 1 ||
        X509_NAME_add_entry_by_txt((X509_NAME *)X509_get_subject_name(cert), "CN",
                                   MBSTRING_ASC,
                                   (const unsigned char *)cn, -1, -1, 0) != 1) {
        X509_free(cert);
        return NULL;
    }
    X509_set_issuer_name(cert,
                         X509_get_subject_name(issuer_cert != NULL ? issuer_cert : cert));
    X509V3_set_ctx(&ext_ctx, issuer_cert != NULL ? issuer_cert : cert,
                   cert, NULL, NULL, 0);
    mitm_add_ext(cert, &ext_ctx, NID_basic_constraints,
                 is_ca ? "critical,CA:true,pathlen:0" : "critical,CA:false");
    mitm_add_ext(cert, &ext_ctx, NID_key_usage,
                 is_ca ? "critical,keyCertSign,cRLSign"
                       : "critical,digitalSignature,keyEncipherment");
    if (!is_ca) {
        mitm_add_ext(cert, &ext_ctx, NID_ext_key_usage, "serverAuth");
        if (san_value != NULL)
            mitm_add_ext(cert, &ext_ctx, NID_subject_alt_name, san_value);
    }
    mitm_add_ext(cert, &ext_ctx, NID_subject_key_identifier, "hash");
    mitm_add_ext(cert, &ext_ctx, NID_authority_key_identifier, "keyid");
    if (X509_sign(cert, issuer_key, EVP_sha256()) == 0) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

#ifdef _WIN32
static bool
mitm_install_ca(X509 *cert)
{
    int der_len = i2d_X509(cert, NULL);
    unsigned char *der, *p;
    PCCERT_CONTEXT ctx;
    HCERTSTORE store;
    bool ok = false;

    if (der_len <= 0)
        return false;
    der = g_try_malloc(der_len);
    if (der == NULL)
        return false;
    p = der;
    i2d_X509(cert, &p);

    ctx = CertCreateCertificateContext(X509_ASN_ENCODING, der, der_len);
    if (ctx != NULL) {
        store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, X509_ASN_ENCODING, 0,
                              CERT_SYSTEM_STORE_CURRENT_USER, L"Root");
        if (store != NULL) {
            ok = CertAddCertificateContextToStore(store, ctx,
                                                  CERT_STORE_ADD_REPLACE_EXISTING,
                                                  NULL) != 0;
            CertCloseStore(store, 0);
        }
        CertFreeCertificateContext(ctx);
    }
    g_free(der);
    return ok;
}
#else
static bool
mitm_install_ca(X509 *cert)
{
    (void)cert;
    return false;
}
#endif

static bool
mitm_init(void)
{
    char *dir, *crt_path, *key_path;
    FILE *f;

    if (mitm_ready)
        return true;

    dir = g_build_filename(g_get_user_data_dir(), "Wireshark",
                           "proxydump-ca", NULL);
    g_mkdir_with_parents(dir, 0700);
    crt_path = g_build_filename(dir, "ca.crt", NULL);
    key_path = g_build_filename(dir, "ca.key", NULL);

    f = fopen(crt_path, "r");
    if (f != NULL) {
        mitm_ca_cert = PEM_read_X509(f, NULL, NULL, NULL);
        fclose(f);
    }
    f = fopen(key_path, "r");
    if (f != NULL) {
        mitm_ca_key = PEM_read_PrivateKey(f, NULL, NULL, NULL);
        fclose(f);
    }

    if (mitm_ca_cert == NULL || mitm_ca_key == NULL) {
        if (mitm_ca_cert != NULL) {
            X509_free(mitm_ca_cert);
            mitm_ca_cert = NULL;
        }
        if (mitm_ca_key != NULL) {
            EVP_PKEY_free(mitm_ca_key);
            mitm_ca_key = NULL;
        }
        mitm_ca_key = mitm_make_rsa_key();
        if (mitm_ca_key != NULL)
            mitm_ca_cert = mitm_make_cert(mitm_ca_key,
                                          "Wireshark proxydump MITM CA",
                                          true, NULL, mitm_ca_key, NULL,
                                          3650);
        if (mitm_ca_cert == NULL) {
            ws_warning("Can't create MITM CA keys; HTTPS interception disabled");
            g_free(dir);
            g_free(crt_path);
            g_free(key_path);
            return false;
        }
        f = fopen(crt_path, "wb");
        if (f != NULL) {
            PEM_write_X509(f, mitm_ca_cert);
            fclose(f);
        }
        f = fopen(key_path, "wb");
        if (f != NULL) {
            PEM_write_PrivateKey(f, mitm_ca_key, NULL, NULL, 0, NULL, NULL);
            fclose(f);
        }
        ws_debug("Generated MITM CA in %s", dir);
    }

    if (!mitm_install_ca(mitm_ca_cert)) {
        ws_warning("Can't install MITM CA into the per-user Root store; "
                   "HTTPS interception disabled (CA saved in %s)", dir);
        g_free(dir);
        g_free(crt_path);
        g_free(key_path);
        return false;
    }

    mitm_upstream_ctx = SSL_CTX_new(TLS_client_method());
    if (mitm_upstream_ctx == NULL) {
        g_free(dir);
        g_free(crt_path);
        g_free(key_path);
        return false;
    }
    SSL_CTX_set_verify(mitm_upstream_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_default_verify_paths(mitm_upstream_ctx);
    SSL_CTX_set_min_proto_version(mitm_upstream_ctx, TLS1_2_VERSION);
#ifdef _WIN32
    /* OpenSSL's default verify paths may not be populated in every
     * build environment; the Windows trust store always is.  Load
     * the machine and user Root stores into the verify store. */
    {
        static const DWORD store_flags[] = {
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            CERT_SYSTEM_STORE_CURRENT_USER,
        };
        X509_STORE *store = SSL_CTX_get_cert_store(mitm_upstream_ctx);
        unsigned loaded = 0;
        unsigned s;

        for (s = 0; s < G_N_ELEMENTS(store_flags); s++) {
            HCERTSTORE win_store = CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W, X509_ASN_ENCODING, 0,
                store_flags[s], L"Root");
            PCCERT_CONTEXT cert_ctx = NULL;

            if (win_store == NULL)
                continue;
            while ((cert_ctx = CertEnumCertificatesInStore(win_store,
                                                            cert_ctx)) != NULL) {
                const unsigned char *p = cert_ctx->pbCertEncoded;
                X509 *x = d2i_X509(NULL, &p, cert_ctx->cbCertEncoded);

                if (x != NULL) {
                    if (X509_STORE_add_cert(store, x) == 1)
                        loaded++;
                    X509_free(x);
                }
            }
            CertCloseStore(win_store, 0);
        }
        ws_debug("Loaded %u CA certificates from the Windows Root stores",
                 loaded);
    }
#endif

    mitm_leaf_cache = g_hash_table_new_full(g_str_hash, g_str_equal, g_free,
                                            (GDestroyNotify)SSL_CTX_free);
    mitm_ready = true;
    ws_debug("MITM ready, CA in %s", dir);
    g_free(dir);
    g_free(crt_path);
    g_free(key_path);
    return true;
}

static int
mitm_alpn_select(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                 const unsigned char *in, unsigned int inlen, void *arg)
{
    static const char want[] = "http/1.1";
    const unsigned char *p = in;

    (void)ssl;
    (void)arg;
    while (p < in + inlen) {
        unsigned int len = *p++;

        if (p + len > in + inlen)
            break;
        if (len == sizeof(want) - 1 && memcmp(p, want, len) == 0) {
            *out = (const unsigned char *)want;
            *outlen = len;
            return SSL_TLSEXT_ERR_OK;
        }
        p += len;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static SSL_CTX *
mitm_leaf_ctx(const char *host)
{
    SSL_CTX *ctx;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    struct in_addr addr4;
    struct in6_addr addr6;
    bool is_ip;
    char *san;

    g_mutex_lock(&mitm_leaf_lock);
    ctx = g_hash_table_lookup(mitm_leaf_cache, host);
    if (ctx != NULL) {
        g_mutex_unlock(&mitm_leaf_lock);
        return ctx;
    }

    is_ip = inet_pton(AF_INET, host, &addr4) == 1 ||
            inet_pton(AF_INET6, host, &addr6) == 1;
    san = g_strdup_printf("%s:%s", is_ip ? "IP" : "DNS", host);
    key = mitm_make_rsa_key();
    if (key != NULL)
        cert = mitm_make_cert(key, host, false, mitm_ca_cert, mitm_ca_key,
                              san, 398);
    g_free(san);

    ctx = NULL;
    if (cert != NULL && key != NULL) {
        ctx = SSL_CTX_new(TLS_server_method());
        if (ctx != NULL &&
            (SSL_CTX_use_certificate(ctx, cert) != 1 ||
             SSL_CTX_use_PrivateKey(ctx, key) != 1)) {
            SSL_CTX_free(ctx);
            ctx = NULL;
        } else if (ctx != NULL) {
            SSL_CTX_set_alpn_select_cb(ctx, mitm_alpn_select, NULL);
        }
    }
    if (cert != NULL)
        X509_free(cert);
    if (key != NULL)
        EVP_PKEY_free(key);

    if (ctx != NULL)
        g_hash_table_insert(mitm_leaf_cache, g_strdup(host), ctx);
    g_mutex_unlock(&mitm_leaf_lock);
    return ctx;
}

typedef struct {
    conn_t         *conn;
    SSL            *src_ssl; /* NULL for raw socket relay */
    SSL            *dst_ssl;
    GMutex         *src_lock; /* serialises access to each SSL object */
    GMutex         *dst_lock;
    socket_handle_t src_sock;
    socket_handle_t dst_sock;
    bool            from_client;
} mitm_pump_t;

static gpointer
mitm_pump(gpointer data)
{
    mitm_pump_t *pump = data;
    uint8_t buf[16384];

    for (;;) {
        int n, off, w, err;

        if (pump->src_ssl != NULL) {
            g_mutex_lock(pump->src_lock);
            n = SSL_read(pump->src_ssl, buf, sizeof(buf));
            err = (n <= 0) ? SSL_get_error(pump->src_ssl, n) : SSL_ERROR_NONE;
            g_mutex_unlock(pump->src_lock);
            if (n <= 0) {
                if (err == SSL_ERROR_WANT_READ ||
                    err == SSL_ERROR_WANT_WRITE)
                    continue;
                ws_debug("Relay pump read end from_client=%d n=%d err=%d %s",
                         pump->from_client, n, err,
                         ERR_reason_error_string(ERR_get_error()));
                break;
            }
        } else {
            n = (int)recv(pump->src_sock, (char *)buf, sizeof(buf), 0);
            if (n <= 0)
                break;
        }

        emit_payload(pump->conn, pump->from_client, buf, (uint32_t)n);

        off = 0;
        while (off < n) {
            if (pump->dst_ssl != NULL) {
                g_mutex_lock(pump->dst_lock);
                w = SSL_write(pump->dst_ssl, buf + off, n - off);
                err = (w <= 0) ? SSL_get_error(pump->dst_ssl, w)
                               : SSL_ERROR_NONE;
                g_mutex_unlock(pump->dst_lock);
                if (w <= 0) {
                    if (err == SSL_ERROR_WANT_READ ||
                        err == SSL_ERROR_WANT_WRITE)
                        continue;
                    ws_debug("Relay pump write end from_client=%d w=%d err=%d %s",
                             pump->from_client, w, err,
                             ERR_reason_error_string(ERR_get_error()));
                    return NULL;
                }
            } else {
                w = (int)send(pump->dst_sock, (const char *)buf + off,
                              n - off, 0);
                if (w <= 0)
                    return NULL;
            }
            off += w;
        }
    }
    return NULL;
}

static void
conn_emit_teardown(conn_t *conn)
{
    emit_client_data(conn, TCP_FIN | TCP_ACK, NULL, 0);
    conn->client_seq += 1;
    emit_server_data(conn, TCP_ACK, NULL, 0);
    emit_server_data(conn, TCP_FIN | TCP_ACK, NULL, 0);
    conn->server_seq += 1;
    emit_client_data(conn, TCP_ACK, NULL, 0);
}

static void
wake_socket(socket_handle_t sock)
{
#ifdef _WIN32
    shutdown(sock, SD_BOTH);
#else
    shutdown(sock, SHUT_RDWR);
#endif
}

/*
 * Single-threaded relay loop for an established MITM connection.
 * Both SSL objects are touched only from this thread, using
 * non-blocking sockets driven by select() plus SSL_pending():
 * WANT_READ/WANT_WRITE simply retry on the next iteration.  (Two
 * pump threads sharing each SSL object, and socket timeouts firing
 * mid-record, both corrupt the TLS state machine.)
 */
static void
conn_mitm_loop(conn_t *conn, SSL *client_ssl, SSL *upstream_ssl)
{
    GByteArray *pq_c2s = g_byte_array_new(); /* plaintext, client -> server */
    GByteArray *pq_s2c = g_byte_array_new(); /* plaintext, server -> client */
    gsize pq_c2s_off = 0, pq_s2c_off = 0;
    bool c2s_eof = false, s2c_eof = false;
    bool upstream_shutdown_sent = false, client_shutdown_sent = false;
    uint8_t buf[16384];

    set_nonblocking(conn->client_sock);
    set_nonblocking(conn->upstream_sock);
    SSL_set_mode(client_ssl, SSL_MODE_ENABLE_PARTIAL_WRITE);
    SSL_set_mode(upstream_ssl, SSL_MODE_ENABLE_PARTIAL_WRITE);

    while (!(c2s_eof && s2c_eof)) {
        fd_set read_set, write_set;
        struct timeval tv;
        socket_handle_t highest = conn->client_sock;
        int sel;

        if (conn->upstream_sock > highest)
            highest = conn->upstream_sock;

        FD_ZERO(&read_set);
        FD_ZERO(&write_set);
        if (!c2s_eof && pq_c2s->len - pq_c2s_off == 0)
            FD_SET(conn->client_sock, &read_set);
        if (!s2c_eof && pq_s2c->len - pq_s2c_off == 0)
            FD_SET(conn->upstream_sock, &read_set);
        if (pq_s2c->len - pq_s2c_off > 0)
            FD_SET(conn->client_sock, &write_set);
        if (pq_c2s->len - pq_c2s_off > 0)
            FD_SET(conn->upstream_sock, &write_set);

        tv.tv_sec = 0;
        tv.tv_usec = 200000;
#ifdef _WIN32
        sel = select(0, &read_set, &write_set, NULL, &tv);
#else
        sel = select((int)highest + 1, &read_set, &write_set, NULL, &tv);
#endif
        if (sel < 0) {
            if (sock_would_block() || errno == EINTR)
                continue;
            break;
        }

        /* Read newly available plaintext from the client. */
        if (!c2s_eof && (SSL_pending(client_ssl) > 0 ||
                         FD_ISSET(conn->client_sock, &read_set))) {
            int n = SSL_read(client_ssl, buf, sizeof(buf));

            if (n > 0) {
                emit_payload(conn, true, buf, (uint32_t)n);
                queue_bytes(pq_c2s, &pq_c2s_off, buf, (gsize)n);
            } else {
                int err = SSL_get_error(client_ssl, n);

                if (err != SSL_ERROR_WANT_READ &&
                    err != SSL_ERROR_WANT_WRITE) {
                    ws_debug("MITM client read ended: %s",
                             ERR_reason_error_string(ERR_get_error()));
                    c2s_eof = true;
                }
            }
        }

        /* Read newly available plaintext from the server. */
        if (!s2c_eof && (SSL_pending(upstream_ssl) > 0 ||
                         FD_ISSET(conn->upstream_sock, &read_set))) {
            int n = SSL_read(upstream_ssl, buf, sizeof(buf));

            if (n > 0) {
                emit_payload(conn, false, buf, (uint32_t)n);
                queue_bytes(pq_s2c, &pq_s2c_off, buf, (gsize)n);
            } else {
                int err = SSL_get_error(upstream_ssl, n);

                if (err != SSL_ERROR_WANT_READ &&
                    err != SSL_ERROR_WANT_WRITE) {
                    ws_debug("MITM server read ended: %s",
                             ERR_reason_error_string(ERR_get_error()));
                    s2c_eof = true;
                }
            }
        }

        /* Forward queued plaintext to the server. */
        while (!c2s_eof && pq_c2s->len - pq_c2s_off > 0) {
            int w = SSL_write(upstream_ssl, pq_c2s->data + pq_c2s_off,
                              (int)(pq_c2s->len - pq_c2s_off));

            if (w > 0) {
                pq_c2s_off += (gsize)w;
                if (pq_c2s_off == pq_c2s->len) {
                    g_byte_array_set_size(pq_c2s, 0);
                    pq_c2s_off = 0;
                }
                continue;
            }
            {
                int err = SSL_get_error(upstream_ssl, w);

                if (err == SSL_ERROR_WANT_READ ||
                    err == SSL_ERROR_WANT_WRITE)
                    break;
                ws_debug("MITM write to server ended: %s",
                         ERR_reason_error_string(ERR_get_error()));
                c2s_eof = true;
                break;
            }
        }

        /* Forward queued plaintext to the client. */
        while (!s2c_eof && pq_s2c->len - pq_s2c_off > 0) {
            int w = SSL_write(client_ssl, pq_s2c->data + pq_s2c_off,
                              (int)(pq_s2c->len - pq_s2c_off));

            if (w > 0) {
                pq_s2c_off += (gsize)w;
                if (pq_s2c_off == pq_s2c->len) {
                    g_byte_array_set_size(pq_s2c, 0);
                    pq_s2c_off = 0;
                }
                continue;
            }
            {
                int err = SSL_get_error(client_ssl, w);

                if (err == SSL_ERROR_WANT_READ ||
                    err == SSL_ERROR_WANT_WRITE)
                    break;
                ws_debug("MITM write to client ended: %s",
                         ERR_reason_error_string(ERR_get_error()));
                s2c_eof = true;
                break;
            }
        }

        /* Propagate half-close once the queues have drained. */
        if (c2s_eof && pq_c2s->len - pq_c2s_off == 0 &&
            !upstream_shutdown_sent) {
            SSL_shutdown(upstream_ssl);
            upstream_shutdown_sent = true;
        }
        if (s2c_eof && pq_s2c->len - pq_s2c_off == 0 &&
            !client_shutdown_sent) {
            SSL_shutdown(client_ssl);
            client_shutdown_sent = true;
        }
    }

    g_byte_array_free(pq_c2s, true);
    g_byte_array_free(pq_s2c, true);
}

/*
 * Run the client-side (server) and upstream (client) TLS handshakes
 * for an MITM connection to conn->target_host.  On success, returns
 * true and hands over both SSL objects (still blocking sockets);
 * on failure, both are freed and false is returned.
 */
static bool
conn_mitm_handshake(conn_t *conn, SSL **client_ssl_out, SSL **upstream_ssl_out)
{
    SSL_CTX *leaf = mitm_leaf_ctx(conn->target_host);
    SSL *client_ssl = NULL, *upstream_ssl = NULL;
    static const unsigned char alpn[] =
        { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    struct in_addr addr4;
    struct in6_addr addr6;
    bool is_ip;
    char errbuf[256];
    int accept_rc, connect_rc;

    *client_ssl_out = NULL;
    *upstream_ssl_out = NULL;
    if (leaf == NULL)
        return false;

    is_ip = inet_pton(AF_INET, conn->target_host, &addr4) == 1 ||
            inet_pton(AF_INET6, conn->target_host, &addr6) == 1;
    client_ssl = SSL_new(leaf);
    upstream_ssl = SSL_new(mitm_upstream_ctx);
    if (client_ssl == NULL || upstream_ssl == NULL) {
        if (client_ssl != NULL)
            SSL_free(client_ssl);
        if (upstream_ssl != NULL)
            SSL_free(upstream_ssl);
        return false;
    }
    SSL_set_fd(client_ssl, (int)(uintptr_t)conn->client_sock);
    SSL_set_fd(upstream_ssl, (int)(uintptr_t)conn->upstream_sock);
    if (!is_ip)
        SSL_set_tlsext_host_name(upstream_ssl, conn->target_host);
    SSL_set_alpn_protos(upstream_ssl, alpn, sizeof(alpn));

    accept_rc = SSL_accept(client_ssl);
    connect_rc = (accept_rc == 1) ? SSL_connect(upstream_ssl) : 0;
    if (accept_rc == 1 && connect_rc == 1) {
        *client_ssl_out = client_ssl;
        *upstream_ssl_out = upstream_ssl;
        return true;
    }
    ERR_error_string_n(ERR_get_error(), errbuf, sizeof(errbuf));
    ws_debug("MITM handshake with %s failed: %s",
             conn->target_host, errbuf);
    SSL_free(client_ssl);
    SSL_free(upstream_ssl);
    return false;
}

static bool
send_all(socket_handle_t sock, const uint8_t *data, gsize len)
{
    gsize off = 0;

    while (off < len) {
        int w = send(sock, (const char *)data + off, (int)(len - off), 0);

        if (w <= 0)
            return false;
        off += (gsize)w;
    }
    return true;
}

static bool
mem_contains_ci(const uint8_t *hay, gsize haylen,
                const char *needle, gsize needle_len)
{
    gsize i, j;

    if (needle_len == 0 || haylen < needle_len)
        return false;
    for (i = 0; i + needle_len <= haylen; i++) {
        for (j = 0; j < needle_len; j++) {
            if (tolower(hay[i + j]) != tolower((unsigned char)needle[j]))
                break;
        }
        if (j == needle_len)
            return true;
    }
    return false;
}

static void
scan_append(GByteArray *scan, const uint8_t *data, gsize len)
{
    gsize i;

    for (i = 0; i < len; i++) {
        uint8_t lc = (uint8_t)tolower(data[i]);

        g_byte_array_append(scan, &lc, 1);
    }
    if (scan->len > 256) {
        memmove(scan->data, scan->data + scan->len - 128, 128);
        g_byte_array_set_size(scan, 128);
    }
}

/*
 * STARTTLS upgrade triggers by protocol: the client command that
 * requests the upgrade and a substring of the server's approval
 * response, after which TLS starts on the same connection.
 * PostgreSQL's trigger is binary (the 8-byte SSLRequest) and its
 * approval is the single byte 'S', handled specially below.
 */
typedef struct {
    uint16_t    port;
    const char *client_trig;
    gsize       client_trig_len;
    const char *server_trig;
    gsize       server_trig_len;
} starttls_proto_t;

static const starttls_proto_t starttls_protos[] = {
    { 21,   "auth tls",    8,  "234",       3 },  /* FTP */
    { 25,   "starttls",    8,  "220",       3 },  /* SMTP */
    { 587,  "starttls",    8,  "220",       3 },  /* SMTP submission */
    { 110,  "stls",        4,  "+ok",       3 },  /* POP3 */
    { 119,  "starttls",    8,  "382",       3 },  /* NNTP */
    { 143,  "starttls",    8,  "begin tls", 9 },  /* IMAP */
    { 5222, "<starttls",   10, "<proceed",  8 },  /* XMPP */
    { 5269, "<starttls",   10, "<proceed",  8 },  /* XMPP server-to-server */
    { 5432, "\x00\x00\x00\x08\x04\xd2\x16\x2f", 8, "s", 1 }, /* PostgreSQL */
};

/*
 * Relay a plaintext-to-TLS upgrading connection (STARTTLS) until
 * the upgrade completes, then continue it as an MITM connection.
 * Returns 1 when the connection is finished (upgraded and relayed
 * to EOF, or EOF/error before any upgrade), 0 when the caller
 * should fall back to plain relay pumps (not a STARTTLS port, or
 * too much plaintext passed without an upgrade).  Everything
 * relayed here is also emitted as captured payload, so the
 * pre-TLS commands dissect in plaintext and the rest as decrypt­ed
 * protocol data on the original ports.
 */
static int
conn_starttls_relay(conn_t *conn)
{
    const starttls_proto_t *proto = NULL;
    GByteArray *scan_c, *scan_s;
    bool client_seen = false;
    size_t pre_tls = 0;
    unsigned i;
    uint8_t buf[4096];
    int result = 0;

    for (i = 0; i < G_N_ELEMENTS(starttls_protos); i++) {
        if (starttls_protos[i].port == conn->target_port) {
            proto = &starttls_protos[i];
            break;
        }
    }
    if (proto == NULL)
        return 0;

    scan_c = g_byte_array_new();
    scan_s = g_byte_array_new();

    for (;;) {
        fd_set read_set;
        struct timeval tv;
        socket_handle_t highest = conn->client_sock;
        int sel;

        if (conn->upstream_sock > highest)
            highest = conn->upstream_sock;
        FD_ZERO(&read_set);
        FD_SET(conn->client_sock, &read_set);
        FD_SET(conn->upstream_sock, &read_set);
        tv.tv_sec = 0;
        tv.tv_usec = 200000;
#ifdef _WIN32
        sel = select(0, &read_set, NULL, NULL, &tv);
#else
        sel = select((int)highest + 1, &read_set, NULL, NULL, &tv);
#endif
        if (sel < 0) {
            if (sock_would_block() || errno == EINTR)
                continue;
            result = 1;
            break;
        }
        if (sel == 0)
            continue;

        if (FD_ISSET(conn->client_sock, &read_set)) {
            int n = (int)recv(conn->client_sock, (char *)buf,
                              sizeof(buf), 0);

            if (n <= 0) {
                result = 1;
                break;
            }
            emit_payload(conn, true, buf, (uint32_t)n);
            scan_append(scan_c, buf, (gsize)n);
            if (!client_seen &&
                mem_contains_ci(scan_c->data, scan_c->len,
                                proto->client_trig,
                                proto->client_trig_len)) {
                client_seen = true;
                g_byte_array_set_size(scan_s, 0);
            }
            if (!send_all(conn->upstream_sock, buf, (gsize)n)) {
                result = 1;
                break;
            }
            pre_tls += (size_t)n;
        }

        if (FD_ISSET(conn->upstream_sock, &read_set)) {
            int n = (int)recv(conn->upstream_sock, (char *)buf,
                              sizeof(buf), 0);
            bool upgraded = false;

            if (n <= 0) {
                result = 1;
                break;
            }
            emit_payload(conn, false, buf, (uint32_t)n);
            if (client_seen) {
                if (proto->port == 5432) {
                    upgraded = (buf[0] == 'S');
                } else {
                    scan_append(scan_s, buf, (gsize)n);
                    upgraded = mem_contains_ci(scan_s->data, scan_s->len,
                                               proto->server_trig,
                                               proto->server_trig_len);
                }
            }
            if (!send_all(conn->client_sock, buf, (gsize)n)) {
                result = 1;
                break;
            }
            pre_tls += (size_t)n;
            if (upgraded) {
                SSL *cssl = NULL, *ussl = NULL;

                if (conn_mitm_handshake(conn, &cssl, &ussl)) {
                    conn_mitm_loop(conn, cssl, ussl);
                    SSL_free(cssl);
                    SSL_free(ussl);
                }
                result = 1;
                break;
            }
        }

        if (pre_tls > 262144) {
            result = 0; /* give up detecting; plain relay from here */
            break;
        }
    }

    g_byte_array_free(scan_c, true);
    g_byte_array_free(scan_s, true);
    return result;
}

/*
 * Relay thread for one CONNECT connection handed off from the main
 * loop.  Owns the conn and frees it with conn_free() at the end.
 */
static gpointer
conn_relay_thread(gpointer data)
{
    conn_t *conn = data;
    SSL *client_ssl = NULL, *upstream_ssl = NULL;
    bool use_mitm = false;
    uint8_t peek = 0;
    int have_peek = 0;
    mitm_pump_t pump_c2s, pump_s2c;
    GThread *t1, *t2;

    set_blocking(conn->client_sock);
    set_blocking(conn->upstream_sock);
    flush_queue(conn->client_sock, conn->to_client, &conn->to_client_off);
    flush_queue(conn->upstream_sock, conn->to_upstream,
                &conn->to_upstream_off);

    /* Peek at the first client byte (briefly): a TLS ClientHello
     * starts with record type 0x16.  On timeout, relay raw so that
     * server-first protocols (SMTP, FTP banners) still work. */
    {
        fd_set read_set;
        struct timeval tv;
        int sel;

        FD_ZERO(&read_set);
        FD_SET(conn->client_sock, &read_set);
        tv.tv_sec = 0;
        tv.tv_usec = 500000;
#ifdef _WIN32
        sel = select(0, &read_set, NULL, NULL, &tv);
#else
        sel = select((int)conn->client_sock + 1, &read_set, NULL, NULL, &tv);
#endif
        if (sel > 0 && FD_ISSET(conn->client_sock, &read_set) &&
            recv(conn->client_sock, (char *)&peek, 1, MSG_PEEK) == 1)
            have_peek = 1;
    }

    if (mitm_ready && !conn->mitm_disabled && have_peek && peek == 0x16 &&
        conn->target_host[0] != '\0') {
        if (conn_mitm_handshake(conn, &client_ssl, &upstream_ssl)) {
            use_mitm = true;
        } else {
            /* ClientHello bytes are consumed; cannot fall back. */
            conn_emit_teardown(conn);
            conn_free(conn);
            return NULL;
        }
    }

    if (use_mitm) {
        conn_mitm_loop(conn, client_ssl, upstream_ssl);
        SSL_free(client_ssl);
        SSL_free(upstream_ssl);
    } else if (mitm_ready && !conn->mitm_disabled &&
               conn_starttls_relay(conn)) {
        /* STARTTLS upgrade handled (and relayed) inside. */
    } else {
        /* Raw relay in two pump threads (non-TLS connections). */
        pump_c2s.conn = conn;
        pump_c2s.src_ssl = NULL;
        pump_c2s.dst_ssl = NULL;
        pump_c2s.src_lock = NULL;
        pump_c2s.dst_lock = NULL;
        pump_c2s.src_sock = conn->client_sock;
        pump_c2s.dst_sock = conn->upstream_sock;
        pump_c2s.from_client = true;

        pump_s2c.conn = conn;
        pump_s2c.src_ssl = NULL;
        pump_s2c.dst_ssl = NULL;
        pump_s2c.src_lock = NULL;
        pump_s2c.dst_lock = NULL;
        pump_s2c.src_sock = conn->upstream_sock;
        pump_s2c.dst_sock = conn->client_sock;
        pump_s2c.from_client = false;

        t1 = g_thread_new("proxydump-relay-c2s", mitm_pump, &pump_c2s);
        t2 = g_thread_new("proxydump-relay-s2c", mitm_pump, &pump_s2c);
        if (t1 != NULL && t2 != NULL) {
            g_thread_join(t1);
            wake_socket(conn->upstream_sock);
            g_thread_join(t2);
        } else if (t1 != NULL) {
            mitm_pump(&pump_s2c);
            g_thread_join(t1);
        } else if (t2 != NULL) {
            mitm_pump(&pump_c2s);
            wake_socket(conn->upstream_sock);
            g_thread_join(t2);
        } else {
            mitm_pump(&pump_c2s);
            wake_socket(conn->upstream_sock);
            mitm_pump(&pump_s2c);
        }
    }
    conn_emit_teardown(conn);
    conn_free(conn);
    return NULL;
}

#endif /* HAVE_OPENSSL_MITM */

/* Resolve host (either an IP literal handled by the caller, or a
 * name) and port into conn->remote_addr.  Returns false on failure.
 * NOTE: getaddrinfo() blocks; acceptable here because it only runs
 * once per connection and loopback DNS is normally fast. */
static bool
resolve_target(conn_t *conn, const char *host, uint16_t port)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char port_str[8];

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    g_snprintf(port_str, sizeof(port_str), "%u", port);

    if (getaddrinfo(host, port_str, &hints, &res) != 0 || res == NULL)
        return false;
    memset(&conn->remote_addr, 0, sizeof(conn->remote_addr));
    memcpy(&conn->remote_addr, res->ai_addr,
           res->ai_addrlen < sizeof(conn->remote_addr) ?
               res->ai_addrlen : sizeof(conn->remote_addr));
    freeaddrinfo(res);
    return true;
}

/* ---------------------------------------------------------------- */
/* SOCKS5 UDP ASSOCIATE relay (RFC 1928, section 6)                */
/* ---------------------------------------------------------------- */

static bool
sockaddr_equal(const struct sockaddr_storage *a, socklen_t alen,
               const struct sockaddr_storage *b, socklen_t blen)
{
    return alen == blen && memcmp(a, b, alen) == 0;
}

static bool
create_udp_relay(const char *bind_addr, socket_handle_t *out, uint16_t *port_out)
{
    struct sockaddr_storage addr;
    socklen_t addrlen;
    int family;

    memset(&addr, 0, sizeof(addr));
    if (inet_pton(AF_INET, bind_addr, &((struct sockaddr_in *)&addr)->sin_addr) == 1) {
        family = AF_INET;
        addr.ss_family = AF_INET;
        addrlen = sizeof(struct sockaddr_in);
    } else if (inet_pton(AF_INET6, bind_addr,
                         &((struct sockaddr_in6 *)&addr)->sin6_addr) == 1) {
        family = AF_INET6;
        addr.ss_family = AF_INET6;
        addrlen = sizeof(struct sockaddr_in6);
    } else {
        return false;
    }

    *out = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (*out == INVALID_SOCKET)
        return false;
    if (bind(*out, (struct sockaddr *)&addr, addrlen) != 0) {
        closesocket(*out);
        *out = INVALID_SOCKET;
        return false;
    }
    {
        struct sockaddr_storage bound;
        socklen_t bound_len = sizeof(bound);

        memset(&bound, 0, sizeof(bound));
        if (getsockname(*out, (struct sockaddr *)&bound, &bound_len) != 0) {
            closesocket(*out);
            *out = INVALID_SOCKET;
            return false;
        }
        if (bound.ss_family == AF_INET)
            *port_out = ntohs(((struct sockaddr_in *)&bound)->sin_port);
        else
            *port_out = ntohs(((struct sockaddr_in6 *)&bound)->sin6_port);
    }
    return true;
}

/* Relay one datagram received on the association's relay socket. */
static void
udp_assoc_on_datagram(udp_assoc_t *assoc, uint8_t *buf)
{
    struct sockaddr_storage client_addr;
    socklen_t client_len = sizeof(client_addr);
    int received = recvfrom(assoc->relay_sock, (char *)buf, 65536, 0,
                            (struct sockaddr *)&client_addr, &client_len);
    char host[256];
    uint16_t port;
    gsize header_len;
    const uint8_t *payload;
    uint32_t payload_len;
    udp_flow_t *flow;

    if (received < 10)
        return;
    if (buf[0] != 0 || buf[1] != 0)
        return; /* RSV must be zero */
    if (buf[2] != 0)
        return; /* FRAG: fragmentation is not supported (deprecated) */

    switch (buf[3]) {
    case 1: /* IPv4 */
        if (inet_ntop(AF_INET, buf + 4, host, sizeof(host)) == NULL)
            return;
        port = (uint16_t)((buf[8] << 8) | buf[9]);
        header_len = 10;
        break;
    case 3: /* domain name */
        if (buf[4] == 0 || received < 5 + buf[4] + 2)
            return;
        memcpy(host, buf + 5, buf[4]);
        host[buf[4]] = '\0';
        port = (uint16_t)((buf[5 + buf[4]] << 8) | buf[6 + buf[4]]);
        header_len = 5 + buf[4] + 2;
        break;
    case 4: /* IPv6 */
        if (received < 22 ||
            inet_ntop(AF_INET6, buf + 4, host, sizeof(host)) == NULL)
            return;
        port = (uint16_t)((buf[20] << 8) | buf[21]);
        header_len = 22;
        break;
    default:
        return;
    }
    if (port == 0)
        return;
    payload = buf + header_len;
    payload_len = received - (int)header_len;

    for (flow = assoc->flows; flow != NULL; flow = flow->next) {
        if (sockaddr_equal(&flow->client_addr, flow->client_len,
                           &client_addr, client_len) &&
            flow->dest_port == port && g_strcmp0(flow->dest_host, host) == 0)
            break;
    }
    if (flow == NULL) {
        struct addrinfo hints;
        struct addrinfo *res = NULL;
        char port_str[8];

        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        g_snprintf(port_str, sizeof(port_str), "%u", port);
        if (getaddrinfo(host, port_str, &hints, &res) != 0 || res == NULL)
            return;

        flow = g_new0(udp_flow_t, 1);
        memcpy(&flow->client_addr, &client_addr, client_len);
        flow->client_len = client_len;
        memcpy(&flow->dest_addr, res->ai_addr,
               res->ai_addrlen < sizeof(flow->dest_addr) ?
                   res->ai_addrlen : sizeof(flow->dest_addr));
        flow->dest_len = (socklen_t)res->ai_addrlen;
        g_strlcpy(flow->dest_host, host, sizeof(flow->dest_host));
        flow->dest_port = port;
        flow->ip_id = (uint16_t)g_random_int();
        flow->upstream = socket(res->ai_family, SOCK_DGRAM, IPPROTO_UDP);
        freeaddrinfo(res);
        if (flow->upstream == INVALID_SOCKET ||
            connect(flow->upstream, (struct sockaddr *)&flow->dest_addr,
                    flow->dest_len) != 0) {
            if (flow->upstream != INVALID_SOCKET)
                closesocket(flow->upstream);
            g_free(flow);
            return;
        }
        flow->next = assoc->flows;
        assoc->flows = flow;
        ws_debug("UDP relay flow %s:%u created", flow->dest_host,
                 (unsigned)flow->dest_port);
    }

    send(flow->upstream, (const char *)payload, (int)payload_len, 0);
    emit_udp(true, &flow->client_addr, &flow->dest_addr, flow->ip_id++,
             payload, payload_len);
}

/* Relay thread for one UDP ASSOCIATE association. */
static gpointer
udp_assoc_thread(gpointer data)
{
    udp_assoc_t *assoc = data;
    uint8_t *buf = g_try_malloc(65536);
    udp_flow_t *flow;

    if (buf == NULL)
        goto out;

    while (g_atomic_int_get(&assoc->stop) == 0) {
        fd_set read_set;
        struct timeval timeout;
        socket_handle_t highest = assoc->relay_sock;
        int sel;

        FD_ZERO(&read_set);
        if (assoc->relay_sock != INVALID_SOCKET)
            FD_SET(assoc->relay_sock, &read_set);
        for (flow = assoc->flows; flow != NULL; flow = flow->next) {
            FD_SET(flow->upstream, &read_set);
            if (flow->upstream > highest)
                highest = flow->upstream;
        }

        timeout.tv_sec = 0;
        timeout.tv_usec = 200000;
#ifdef _WIN32
        sel = select(0, &read_set, NULL, NULL, &timeout);
#else
        sel = select((int)highest + 1, &read_set, NULL, NULL, &timeout);
#endif
        if (sel < 0) {
            if (sock_would_block() || errno == EINTR)
                continue;
            break;
        }
        if (sel == 0)
            continue;

        if (assoc->relay_sock != INVALID_SOCKET &&
            FD_ISSET(assoc->relay_sock, &read_set))
            udp_assoc_on_datagram(assoc, buf);

        /* Replies on the per-destination upstream sockets. */
        udp_flow_t **pp = &assoc->flows;

        while (*pp != NULL) {
            flow = *pp;
            if (!FD_ISSET(flow->upstream, &read_set)) {
                pp = &flow->next;
                continue;
            }
            {
                int received = recv(flow->upstream, (char *)buf, 65536, 0);

                if (received < 0 && !sock_would_block()) {
                    /* e.g. ICMP port unreachable on a connected socket */
                    closesocket(flow->upstream);
                    *pp = flow->next;
                    g_free(flow);
                    continue;
                }
                if (received >= 0) {
                    uint8_t hdr[262];
                    gsize hdr_len = 0;
                    uint8_t *out;
                    gsize out_len;

                    hdr[0] = 0;
                    hdr[1] = 0;
                    hdr[2] = 0;
                    if (flow->dest_addr.ss_family == AF_INET) {
                        hdr[3] = 1;
                        memcpy(hdr + 4, &((struct sockaddr_in *)&flow->dest_addr)->sin_addr, 4);
                        phtonu16(hdr + 8, flow->dest_port);
                        hdr_len = 10;
                    } else if (flow->dest_addr.ss_family == AF_INET6) {
                        hdr[3] = 4;
                        memcpy(hdr + 4, &((struct sockaddr_in6 *)&flow->dest_addr)->sin6_addr, 16);
                        phtonu16(hdr + 20, flow->dest_port);
                        hdr_len = 22;
                    } else {
                        gsize hlen = strlen(flow->dest_host);

                        hdr[3] = 3;
                        hdr[4] = (uint8_t)hlen;
                        memcpy(hdr + 5, flow->dest_host, hlen);
                        phtonu16(hdr + 5 + hlen, flow->dest_port);
                        hdr_len = 5 + hlen + 2;
                    }

                    out_len = hdr_len + (gsize)received;
                    out = g_try_malloc(out_len);
                    if (out != NULL) {
                        memcpy(out, hdr, hdr_len);
                        if (received > 0)
                            memcpy(out + hdr_len, buf, received);
                        sendto(assoc->relay_sock, (const char *)out,
                               (int)out_len, 0,
                               (struct sockaddr *)&flow->client_addr,
                               flow->client_len);
                        g_free(out);
                    }
                    emit_udp(false, &flow->dest_addr, &flow->client_addr,
                             flow->ip_id++, buf, (uint32_t)received);
                }
            }
            pp = &flow->next;
        }
    }

out:
    if (assoc->relay_sock != INVALID_SOCKET)
        closesocket(assoc->relay_sock);
    while (assoc->flows != NULL) {
        udp_flow_t *next = assoc->flows->next;

        closesocket(assoc->flows->upstream);
        g_free(assoc->flows);
        assoc->flows = next;
    }
    g_free(buf);
    g_free(assoc);
    return NULL;
}

/*
 * Start a UDP ASSOCIATE relay for conn and queue the success reply
 * carrying the relay address.  The caller sets CONN_UDP_ASSOC.
 */
static bool
udp_assoc_begin(conn_t *conn)
{
    udp_assoc_t *assoc = g_new0(udp_assoc_t, 1);
    uint16_t relay_port = 0;
    uint8_t reply[22];
    gsize reply_len;
    struct in_addr addr4;
    struct in6_addr addr6;
    GThread *thread;

    assoc->relay_sock = INVALID_SOCKET;
    if (!create_udp_relay(proxy_listen_addr != NULL ? proxy_listen_addr : "127.0.0.1",
                          &assoc->relay_sock, &relay_port)) {
        g_free(assoc);
        return false;
    }

    thread = g_thread_new("proxydump-udp-assoc", udp_assoc_thread, assoc);
    if (thread == NULL) {
        closesocket(assoc->relay_sock);
        g_free(assoc);
        return false;
    }
    g_thread_unref(thread);
    conn->udp_assoc = assoc;

    reply[0] = 5; /* VER */
    reply[1] = 0; /* REP: succeeded */
    reply[2] = 0; /* RSV */
    if (inet_pton(AF_INET, proxy_listen_addr, &addr4) == 1 &&
        g_strcmp0(proxy_listen_addr, "0.0.0.0") != 0) {
        reply[3] = 1;
        memcpy(reply + 4, &addr4, 4);
        reply_len = 10;
    } else if (proxy_listen_addr != NULL &&
               inet_pton(AF_INET6, proxy_listen_addr, &addr6) == 1 &&
               g_strcmp0(proxy_listen_addr, "::") != 0) {
        reply[3] = 4;
        memcpy(reply + 4, &addr6, 16);
        reply_len = 22;
    } else {
        reply[3] = 1;
        reply[4] = 127;
        reply[5] = 0;
        reply[6] = 0;
        reply[7] = 1;
        reply_len = 10;
    }
    phtonu16(reply + reply_len - 2, relay_port);
    queue_bytes(conn->to_client, &conn->to_client_off, reply, reply_len);
    ws_debug("UDP ASSOCIATE relay on %s:%u",
             proxy_listen_addr != NULL ? proxy_listen_addr : "127.0.0.1",
             (unsigned)relay_port);
    return true;
}

/*
 * Parse as much of the handshake as the buffered bytes allow.
 * Returns false if the connection should be dropped at once.
 */
static bool
conn_parse_handshake(conn_t *conn)
{
    uint8_t *buf = conn->inbuf->data;
    guint len = conn->inbuf->len;

    if (conn->state == CONN_FAILED || conn->state == CONN_RELAY ||
        conn->state == CONN_UDP_ASSOC || conn->state == CONN_BIND_WAIT)
        return true;
    if (len == 0)
        return true;

    if (conn->state == CONN_GREETING) {
        if (buf[0] == 0x05) {
            /* SOCKS5 greeting: VER NMETHODS METHODS... */
            if (len < 2)
                return true;
            if (len < (guint)(2 + buf[1]))
                return true;
            /* Only "no authentication" is offered. */
            uint8_t reply[2] = { 5, 0 };
            queue_bytes(conn->to_client, &conn->to_client_off, reply, 2);
            /* Drop the greeting, keep any pipelined request. */
            gsize rest = len - (2 + buf[1]);
            if (rest > 0)
                memmove(buf, buf + (2 + buf[1]), rest);
            g_byte_array_set_size(conn->inbuf, (guint)rest);
            /* The request that follows starts with VER=5 too, so it
             * must be parsed in the request state, not here. */
            conn->state = CONN_REQUEST;
            return conn_parse_handshake(conn);
        }
        if (buf[0] >= 'A' && buf[0] <= 'Z') {
            /* HTTP proxy request (CONNECT for HTTPS, or a plain
             * method with an absolute URI for HTTP, as browsers send
             * when configured with an HTTP proxy).  Wait for the
             * end of the header block. */
            conn->http_mode = true;
            char *hdr_end = NULL;
            if (len >= 4) {
                /* Search for "\r\n\r\n", tolerating "\n\n". */
                char *text = (char *)g_memdup2(buf, len + 1);
                text[len] = '\0';
                char *p = strstr(text, "\r\n\r\n");
                if (p != NULL)
                    hdr_end = p + 4;
                else if ((p = strstr(text, "\n\n")) != NULL)
                    hdr_end = p + 2;
                if (hdr_end != NULL) {
                    char *line_end = strstr(text, "\r\n");
                    char hostport[512];
                    char *method_end, *space2;
                    bool ok = false;
                    bool rewrite_http = false;
                    char method[16] = "";
                    char path[2048] = "/";

                    if (line_end != NULL)
                        *line_end = '\0';
                    method_end = strchr(text, ' ');
                    space2 = method_end ? strchr(method_end + 1, ' ') : NULL;
                    if (method_end != NULL && space2 != NULL &&
                        (gsize)(space2 - (method_end + 1)) < sizeof(hostport)) {
                        memcpy(hostport, method_end + 1,
                               (gsize)(space2 - (method_end + 1)));
                        hostport[space2 - (method_end + 1)] = '\0';
                        if (strncmp(text, "CONNECT ", 8) == 0) {
                            /* host:port, or [ipv6]:port. */
                            char *colon = strrchr(hostport, ':');
                            if (colon != NULL && colon != hostport) {
                                char *endptr = NULL;
                                long pnum = strtol(colon + 1, &endptr, 10);
                                char *h = hostport;
                                if (*h == '[') {
                                    h++;
                                    char *br = strchr(h, ']');
                                    if (br != NULL)
                                        *br = '\0';
                                }
                                *colon = '\0';
                                if (*endptr == '\0' && pnum > 0 && pnum < 65536 &&
                                    resolve_target(conn, h, (uint16_t)pnum)) {
                                    ok = true;
                                    g_strlcpy(conn->target_host, h,
                                              sizeof(conn->target_host));
                                    conn->target_port = (uint16_t)pnum;
                                }
                            }
                        } else if (method_end != NULL &&
                                   g_ascii_strncasecmp(hostport, "http://", 7) == 0) {
                            /* Plain HTTP proxy request:
                             * METHOD http://host[:port]/path HTTP/x */
                            char auth[512];
                            char *slash = strchr(hostport + 7, '/');
                            gsize auth_len = slash ?
                                (gsize)(slash - (hostport + 7)) : strlen(hostport + 7);

                            if (slash != NULL &&
                                (gsize)(slash - hostport) < sizeof(path)) {
                                g_strlcpy(path, slash == hostport + 7 ? "/" : slash, sizeof(path));
                                if (slash != hostport + 7)
                                    g_strlcpy(path, slash, sizeof(path));
                            }
                            if (auth_len >= sizeof(auth))
                                auth_len = sizeof(auth) - 1;
                            memcpy(auth, hostport + 7, auth_len);
                            auth[auth_len] = '\0';
                            char *at = strrchr(auth, '@'); /* strip userinfo */
                            char *h = at ? at + 1 : auth;
                            long pnum = 80;
                            bool port_ok = true;
                            if (*h == '[') {
                                char *br = strchr(h, ']');
                                if (br == NULL) {
                                    port_ok = false;
                                } else {
                                    *br = '\0';
                                    h++;
                                    if (br[1] == ':') {
                                        char *e2 = NULL;
                                        pnum = strtol(br + 2, &e2, 10);
                                        if (*e2 != '\0')
                                            port_ok = false;
                                    }
                                }
                            } else {
                                char *colon = strrchr(h, ':');
                                if (colon) {
                                    char *e2 = NULL;
                                    *colon = '\0';
                                    pnum = strtol(colon + 1, &e2, 10);
                                    if (*e2 != '\0')
                                        port_ok = false;
                                }
                            }
                            gsize mlen = (gsize)(method_end - text);
                            if (mlen >= sizeof(method))
                                mlen = sizeof(method) - 1;
                            memcpy(method, text, mlen);
                            method[mlen] = '\0';
                            if (port_ok && pnum > 0 && pnum < 65536 && *h != '\0' &&
                                resolve_target(conn, h, (uint16_t)pnum)) {
                                ok = true;
                                rewrite_http = true;
                                g_strlcpy(conn->target_host, h,
                                          sizeof(conn->target_host));
                                conn->target_port = (uint16_t)pnum;
                            }
                        }
                    }
                    if (!ok) {
                        gsize rest = len - (gsize)(hdr_end - text);
                        if (rest > 0)
                            memmove(buf, hdr_end, rest);
                        g_byte_array_set_size(conn->inbuf, (guint)rest);
                        g_free(text);
                    } else if (rewrite_http) {
                        /* Rewrite "METHOD http://host/path HTTP/x" as
                         * origin-form "METHOD /path HTTP/1.1", keeping
                         * the remaining headers and any pipelined body. */
                        gsize hdr_off = (gsize)(hdr_end - text);
                        const uint8_t *nl = memchr(buf, '\n', hdr_off);
                        gsize after_first = nl ? (gsize)(nl - buf) + 1 : hdr_off;
                        GByteArray *newbuf = g_byte_array_new();
                        char *reqline = g_strdup_printf("%s %s HTTP/1.1\r\n",
                                                        method, path);
                        g_byte_array_append(newbuf, (const uint8_t *)reqline,
                                            (guint)strlen(reqline));
                        g_free(reqline);
                        if (hdr_off > after_first)
                            g_byte_array_append(newbuf, buf + after_first,
                                                (guint)(hdr_off - after_first));
                        if (len > hdr_off)
                            g_byte_array_append(newbuf, buf + hdr_off,
                                                (guint)(len - hdr_off));
                        g_byte_array_set_size(conn->inbuf, newbuf->len);
                        memcpy(conn->inbuf->data, newbuf->data, newbuf->len);
                        g_byte_array_free(newbuf, true);
                        g_free(text);
                    } else {
                        gsize rest = len - (gsize)(hdr_end - text);
                        if (rest > 0)
                            memmove(buf, hdr_end, rest);
                        g_byte_array_set_size(conn->inbuf, (guint)rest);
                        g_free(text);
                    }
                    if (!ok) {
                        conn->state = CONN_FAILED;
                        conn_http_reply(conn, false);
                        return true;
                    }
                    conn_start_connect(conn);
                    return true;
                }
                g_free(text);
            }
            if (len > PROXYDUMP_MAX_HEADER)
                return false;
            return true;
        }
        return false; /* neither SOCKS5 nor HTTP */
    }

    /* SOCKS5 request state (greeting already consumed). */
    if (len < 4)
        return true;
    if (buf[0] != 5)
        return false;
    uint8_t cmd = buf[1];
    if (cmd != 1 && cmd != 2 && cmd != 3) {
        /* CONNECT, BIND and UDP ASSOCIATE are all supported. */
        conn->state = CONN_FAILED;
        conn_socks_reply(conn, 7);
        return true;
    }
    uint8_t atyp = buf[3];
    gsize need;
    char host[256];
    uint16_t port;

    switch (atyp) {
    case 1: /* IPv4 */
        need = 10;
        if (len < need)
            return true;
        g_snprintf(host, sizeof(host), "%u.%u.%u.%u",
                   buf[4], buf[5], buf[6], buf[7]);
        port = (uint16_t)((buf[8] << 8) | buf[9]);
        break;
    case 3: /* domain name */
        if (len < 5)
            return true;
        need = 5 + buf[4] + 2;
        if (len < need)
            return true;
        if (buf[4] == 0) /* a length byte always fits in host[] */
            return false;
        memcpy(host, buf + 5, buf[4]);
        host[buf[4]] = '\0';
        port = (uint16_t)((buf[5 + buf[4]] << 8) | buf[6 + buf[4]]);
        break;
    case 4: /* IPv6 */
        need = 22;
        if (len < need)
            return true;
        if (inet_ntop(AF_INET6, buf + 4, host, sizeof(host)) == NULL)
            return false;
        port = (uint16_t)((buf[20] << 8) | buf[21]);
        break;
    default:
        conn->state = CONN_FAILED;
        conn_socks_reply(conn, 8);
        return true;
    }
    if (port == 0 && cmd == 1) {
        /* UDP ASSOCIATE requests normally carry DST.PORT 0. */
        conn->state = CONN_FAILED;
        conn_socks_reply(conn, 8);
        return true;
    }

    /* Keep any pipelined payload after the request. */
    gsize rest = len - need;
    if (rest > 0)
        memmove(buf, buf + need, rest);
    g_byte_array_set_size(conn->inbuf, (guint)rest);

    if (cmd == 3) {
        /* UDP ASSOCIATE: the requested DST.ADDR/DST.PORT (usually
         * 0.0.0.0:0) are ignored; the reply carries the relay
         * address.  The TCP connection stays open as the control
         * channel, and the association lives as long as it does. */
        if (!udp_assoc_begin(conn)) {
            conn->state = CONN_FAILED;
            conn_socks_reply(conn, 1);
            return true;
        }
        conn->state = CONN_UDP_ASSOC;
        return true;
    }

    if (cmd == 2) {
        /* BIND: listen for an inbound connection.  The requested
         * DST.ADDR/DST.PORT name the expected peer; like many
         * servers, the expected peer is not enforced. */
        if (!conn_bind_begin(conn)) {
            conn->state = CONN_FAILED;
            conn_socks_reply(conn, 1);
            return true;
        }
        return true;
    }

    g_strlcpy(conn->target_host, host, sizeof(conn->target_host));
    conn->target_port = port;

    if (!resolve_target(conn, host, port)) {
        conn->state = CONN_FAILED;
        conn_socks_reply(conn, 4);
        return true;
    }
    conn_start_connect(conn);
    return true;
}

/* Relay one recv() chunk from one side to the other. */
static void
conn_relay_chunk(conn_t *conn, bool from_client, const uint8_t *data, gsize len)
{
    emit_payload(conn, from_client, data, (uint32_t)len);
    if (from_client)
        queue_bytes(conn->to_upstream, &conn->to_upstream_off, data, len);
    else
        queue_bytes(conn->to_client, &conn->to_client_off, data, len);
}

/* The FIN teardown, emitted once a side reaches EOF. */
static void
conn_emit_fin(conn_t *conn, bool from_client)
{
    if (from_client) {
        emit_client_data(conn, TCP_FIN | TCP_ACK, NULL, 0);
        conn->client_seq += 1;
        emit_server_data(conn, TCP_ACK, NULL, 0);
    } else {
        emit_server_data(conn, TCP_FIN | TCP_ACK, NULL, 0);
        conn->server_seq += 1;
        emit_client_data(conn, TCP_ACK, NULL, 0);
    }
}

static void
conn_maybe_finish(conn_t *conn)
{
    if (conn->dead)
        return;
    if (conn->state == CONN_FAILED &&
        queue_pending(conn->to_client, conn->to_client_off) == 0) {
        conn->dead = true;
        return;
    }
    if (conn->state != CONN_RELAY)
        return;

    /* Half-close propagation: once a direction hits EOF and its
     * queue has drained, shut down the peer's write side. */
    if (conn->client_eof && !conn->upstream_shutdown &&
        queue_pending(conn->to_upstream, conn->to_upstream_off) == 0 &&
        conn->upstream_sock != INVALID_SOCKET) {
        shutdown(conn->upstream_sock, SHUT_WR);
        conn->upstream_shutdown = true;
    }
    if (conn->upstream_eof && !conn->client_shutdown &&
        queue_pending(conn->to_client, conn->to_client_off) == 0 &&
        conn->client_sock != INVALID_SOCKET) {
        shutdown(conn->client_sock, SHUT_WR);
        conn->client_shutdown = true;
    }
    if (conn->client_eof && conn->upstream_eof &&
        queue_pending(conn->to_client, conn->to_client_off) == 0 &&
        queue_pending(conn->to_upstream, conn->to_upstream_off) == 0) {
        conn->dead = true;
    }
}

/* ---------------------------------------------------------------- */
/* Listener and main loop                                            */
/* ---------------------------------------------------------------- */

static bool
setup_listener(const char *bind_addr, uint16_t port, socket_handle_t *out)
{
    struct sockaddr_storage addr;
    int family;
    socklen_t addrlen;
    int one = 1;

    memset(&addr, 0, sizeof(addr));
    if (inet_pton(AF_INET, bind_addr, &((struct sockaddr_in *)&addr)->sin_addr) == 1) {
        family = AF_INET;
        addr.ss_family = AF_INET;
        ((struct sockaddr_in *)&addr)->sin_port = htons(port);
        addrlen = sizeof(struct sockaddr_in);
    } else if (inet_pton(AF_INET6, bind_addr,
                         &((struct sockaddr_in6 *)&addr)->sin6_addr) == 1) {
        family = AF_INET6;
        addr.ss_family = AF_INET6;
        ((struct sockaddr_in6 *)&addr)->sin6_port = htons(port);
        addrlen = sizeof(struct sockaddr_in6);
    } else {
        ws_warning("Invalid listen address '%s' (expected an IPv4 or IPv6 literal).",
                   bind_addr);
        return false;
    }

    *out = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (*out == INVALID_SOCKET) {
        ws_warning("Can't create socket: %s", g_strerror(errno));
        return false;
    }
    if (setsockopt(*out, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                   sizeof(one)) != 0)
        ws_warning("SO_REUSEADDR failed: %s", g_strerror(errno));
    if (bind(*out, (struct sockaddr *)&addr, addrlen) != 0) {
        ws_warning("Can't bind %s:%u: %s", bind_addr, port, g_strerror(errno));
        closesocket(*out);
        *out = INVALID_SOCKET;
        return false;
    }
    if (listen(*out, 16) != 0) {
        ws_warning("listen() failed: %s", g_strerror(errno));
        closesocket(*out);
        *out = INVALID_SOCKET;
        return false;
    }
    set_nonblocking(*out);
    return true;
}

/* ---------------------------------------------------------------- */
/* Per-user Windows system proxy management (Windows only)         */
/* ---------------------------------------------------------------- */

/*
 * While capturing, point the per-user system proxy (HKCU Internet
 * Settings) at this proxy so applications using the system proxy
 * (Chrome/Edge and other WinINET clients) route their traffic
 * through proxydump without manual configuration.  The previous
 * values are kept, with a reference count, in a "Proxydump" subkey
 * of Internet Settings, so they can be restored by a later process:
 * Wireshark terminates the capture process when the user stops the
 * capture, and then re-invokes this extcap with
 * --extcap-cleanup-postkill.  Everything is per-user: no
 * administrator rights are required.
 */
static void system_proxy_release(void);
static void system_proxy_cleanup_postkill(void);

#ifdef _WIN32

#define PROXY_SETTINGS_PATH L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
#define PROXY_STATE_PATH    L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Proxydump"

static bool proxy_counted_here;   /* this process incremented the state refcount */
static bool proxy_released_here;  /* this process already released it */

typedef struct {
    bool    enable_exists;
    DWORD   enable;
    bool    server_exists;
    wchar_t server[512];
    bool    override_exists;
    wchar_t override[1024];
} proxy_saved_t;

static bool
proxy_read_dword(HKEY key, const wchar_t *name, DWORD *out)
{
    DWORD type = 0;
    DWORD size = sizeof(*out);

    *out = 0;
    if (RegQueryValueExW(key, name, NULL, &type, (LPBYTE)out, &size) != ERROR_SUCCESS)
        return false;
    return type == REG_DWORD && size == sizeof(*out);
}

static bool
proxy_read_string(HKEY key, const wchar_t *name, wchar_t *buf, DWORD buf_chars)
{
    DWORD type = 0;
    DWORD size = buf_chars * (DWORD)sizeof(wchar_t);

    buf[0] = L'\0';
    if (RegQueryValueExW(key, name, NULL, &type, (LPBYTE)buf, &size) != ERROR_SUCCESS)
        return false;
    return type == REG_SZ && size >= sizeof(wchar_t);
}

static bool
proxy_write_dword(HKEY key, const wchar_t *name, DWORD value)
{
    return RegSetValueExW(key, name, 0, REG_DWORD, (const BYTE *)&value,
                          sizeof(value)) == ERROR_SUCCESS;
}

static bool
proxy_write_string(HKEY key, const wchar_t *name, const wchar_t *value)
{
    return RegSetValueExW(key, name, 0, REG_SZ, (const BYTE *)value,
                          (DWORD)((wcslen(value) + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

static void
proxy_notify_changed(void)
{
    InternetSetOptionW(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
    InternetSetOptionW(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
}

static void
proxy_load_saved(HKEY state_key, proxy_saved_t *saved)
{
    DWORD flag = 0;

    memset(saved, 0, sizeof(*saved));
    saved->enable_exists = proxy_read_dword(state_key, L"SavedProxyEnableExists", &flag) && flag != 0;
    if (saved->enable_exists)
        proxy_read_dword(state_key, L"SavedProxyEnable", &saved->enable);
    saved->server_exists = proxy_read_dword(state_key, L"SavedProxyServerExists", &flag) && flag != 0;
    if (saved->server_exists)
        proxy_read_string(state_key, L"SavedProxyServer", saved->server,
                          G_N_ELEMENTS(saved->server));
    saved->override_exists = proxy_read_dword(state_key, L"SavedProxyOverrideExists", &flag) && flag != 0;
    if (saved->override_exists)
        proxy_read_string(state_key, L"SavedProxyOverride", saved->override,
                          G_N_ELEMENTS(saved->override));
}

static void
proxy_save_saved(HKEY state_key, const proxy_saved_t *saved)
{
    proxy_write_dword(state_key, L"SavedProxyEnableExists", saved->enable_exists ? 1 : 0);
    if (saved->enable_exists)
        proxy_write_dword(state_key, L"SavedProxyEnable", saved->enable);
    proxy_write_dword(state_key, L"SavedProxyServerExists", saved->server_exists ? 1 : 0);
    if (saved->server_exists)
        proxy_write_string(state_key, L"SavedProxyServer", saved->server);
    proxy_write_dword(state_key, L"SavedProxyOverrideExists", saved->override_exists ? 1 : 0);
    if (saved->override_exists)
        proxy_write_string(state_key, L"SavedProxyOverride", saved->override);
}

static void
system_proxy_do_restore(void)
{
    static const wchar_t *state_values[] = {
        L"RefCount",
        L"SavedProxyEnableExists", L"SavedProxyEnable",
        L"SavedProxyServerExists", L"SavedProxyServer",
        L"SavedProxyOverrideExists", L"SavedProxyOverride",
    };
    HKEY state_key = NULL, settings_key = NULL;
    DWORD refcount = 0;
    proxy_saved_t saved;
    unsigned i;

    if (proxy_released_here)
        return;
    proxy_released_here = true;

    if (RegOpenKeyExW(HKEY_CURRENT_USER, PROXY_STATE_PATH, 0,
                      KEY_QUERY_VALUE | KEY_SET_VALUE,
                      &state_key) != ERROR_SUCCESS)
        return;
    if (!proxy_read_dword(state_key, L"RefCount", &refcount) || refcount == 0) {
        RegCloseKey(state_key);
        return;
    }
    if (refcount > 1) {
        proxy_write_dword(state_key, L"RefCount", refcount - 1);
        RegCloseKey(state_key);
        return;
    }

    /* Last reference: put the saved settings back. */
    proxy_load_saved(state_key, &saved);
    if (RegOpenKeyExW(HKEY_CURRENT_USER, PROXY_SETTINGS_PATH, 0,
                      KEY_SET_VALUE, &settings_key) == ERROR_SUCCESS) {
        if (saved.enable_exists)
            proxy_write_dword(settings_key, L"ProxyEnable", saved.enable);
        else
            RegDeleteValueW(settings_key, L"ProxyEnable");
        if (saved.server_exists)
            proxy_write_string(settings_key, L"ProxyServer", saved.server);
        else
            RegDeleteValueW(settings_key, L"ProxyServer");
        if (saved.override_exists)
            proxy_write_string(settings_key, L"ProxyOverride", saved.override);
        else
            RegDeleteValueW(settings_key, L"ProxyOverride");
        RegCloseKey(settings_key);
        proxy_notify_changed();
    }
    for (i = 0; i < G_N_ELEMENTS(state_values); i++)
        RegDeleteValueW(state_key, state_values[i]);
    RegCloseKey(state_key);
    ws_debug("Restored previous Windows proxy settings");
}

static void
system_proxy_release(void)
{
    if (!proxy_counted_here)
        return;
    system_proxy_do_restore();
}

static void
system_proxy_cleanup_postkill(void)
{
    /* Invoked in a fresh process via --extcap-cleanup-postkill. */
    system_proxy_do_restore();
}

static bool
system_proxy_apply(const char *bind_addr, uint16_t port)
{
    HKEY state_key = NULL, settings_key = NULL;
    proxy_saved_t saved;
    DWORD refcount = 0;
    char proxy_host[64];
    struct in_addr addr4;
    char *server_utf8;
    wchar_t *server_w;
    bool ok = false;

    if (proxy_counted_here)
        return true;

    if (RegCreateKeyExW(HKEY_CURRENT_USER, PROXY_STATE_PATH, 0, NULL, 0,
                        KEY_QUERY_VALUE | KEY_SET_VALUE, NULL,
                        &state_key, NULL) != ERROR_SUCCESS)
        return false;

    if (proxy_read_dword(state_key, L"RefCount", &refcount) && refcount > 0) {
        /* A previous capture was killed before it could restore:
         * keep its saved settings as the ones to restore later. */
        proxy_load_saved(state_key, &saved);
        proxy_write_dword(state_key, L"RefCount", refcount + 1);
    } else {
        HKEY cur = NULL;

        memset(&saved, 0, sizeof(saved));
        if (RegOpenKeyExW(HKEY_CURRENT_USER, PROXY_SETTINGS_PATH, 0,
                          KEY_QUERY_VALUE, &cur) == ERROR_SUCCESS) {
            saved.enable_exists = proxy_read_dword(cur, L"ProxyEnable", &saved.enable);
            saved.server_exists = proxy_read_string(cur, L"ProxyServer", saved.server,
                                                    G_N_ELEMENTS(saved.server));
            saved.override_exists = proxy_read_string(cur, L"ProxyOverride",
                                                      saved.override,
                                                      G_N_ELEMENTS(saved.override));
            RegCloseKey(cur);
        }
        proxy_save_saved(state_key, &saved);
        proxy_write_dword(state_key, L"RefCount", 1);
    }
    proxy_counted_here = true;

    /* How applications on this machine address this proxy.  A
     * specific IPv4 bind address is used as-is; wildcard, IPv6 and
     * hostname binds are addressed through 127.0.0.1. */
    if (inet_pton(AF_INET, bind_addr, &addr4) == 1 &&
        g_strcmp0(bind_addr, "0.0.0.0") != 0)
        g_strlcpy(proxy_host, bind_addr, sizeof(proxy_host));
    else
        g_strlcpy(proxy_host, "127.0.0.1", sizeof(proxy_host));

    server_utf8 = g_strdup_printf("%s:%u", proxy_host, (unsigned)port);
    server_w = g_utf8_to_utf16(server_utf8, -1, NULL, NULL, NULL);
    g_free(server_utf8);

    if (server_w != NULL &&
        RegOpenKeyExW(HKEY_CURRENT_USER, PROXY_SETTINGS_PATH, 0,
                      KEY_SET_VALUE, &settings_key) == ERROR_SUCCESS) {
        ok = proxy_write_dword(settings_key, L"ProxyEnable", 1);
        ok = proxy_write_string(settings_key, L"ProxyServer", server_w) && ok;
        if (saved.override_exists)
            ok = proxy_write_string(settings_key, L"ProxyOverride", saved.override) && ok;
        else
            ok = proxy_write_string(settings_key, L"ProxyOverride", L"<local>") && ok;
        RegCloseKey(settings_key);
    }
    g_free(server_w);
    RegCloseKey(state_key);

    if (ok) {
        proxy_notify_changed();
        atexit(system_proxy_release);
        ws_debug("Windows per-user proxy set to %s:%u for this capture",
                 proxy_host, (unsigned)port);
    }
    return ok;
}

#else /* !_WIN32 */

static bool
system_proxy_apply(const char *bind_addr, uint16_t port)
{
    (void)bind_addr;
    (void)port;
    return false;
}

static void
system_proxy_release(void)
{
}

static void
system_proxy_cleanup_postkill(void)
{
}

#endif /* _WIN32 */

/* Data read from one side while RELAYing (or pipelined early data). */
static void
conn_on_readable(conn_t *conn, bool from_client)
{
    uint8_t buf[PROXYDUMP_IO_SIZE];
    socket_handle_t sock = from_client ? conn->client_sock : conn->upstream_sock;
    int received;

    if (sock == INVALID_SOCKET)
        return;
    received = recv(sock, (char *)buf, sizeof(buf), 0);
    if (received > 0) {
        if (conn->state == CONN_UDP_ASSOC || conn->state == CONN_BIND_WAIT) {
            /* Control channel carries no stream data in these states. */
            return;
        }
        if (conn->state == CONN_RELAY) {
            conn_relay_chunk(conn, from_client, buf, (gsize)received);
        } else if (from_client) {
            /* Handshake bytes, or early data while connecting. */
            if (conn->inbuf->len + (guint)received > PROXYDUMP_MAX_HEADER * 16) {
                conn->dead = true;
                return;
            }
            g_byte_array_append(conn->inbuf, buf, (guint)received);
            if (!conn_parse_handshake(conn))
                conn->dead = true;
        }
        /* Data from the server before RELAY cannot happen. */
        return;
    }
    if (received == 0) {
        if (conn->state == CONN_RELAY) {
            if (from_client && !conn->client_eof) {
                conn->client_eof = true;
                conn_emit_fin(conn, true);
            } else if (!from_client && !conn->upstream_eof) {
                conn->upstream_eof = true;
                conn_emit_fin(conn, false);
            }
        } else if (from_client) {
            conn->dead = true;
        }
        return;
    }
    if (!sock_would_block())
        conn->dead = true;
}

static void
run_proxy(const char *fifo, const char *bind_addr, uint16_t port,
          bool set_system_proxy, bool use_mitm)
{
    socket_handle_t listener = INVALID_SOCKET;
    GList *conns = NULL;
    uint64_t bytes_written = 0;
    int err = 0;

    if (g_strcmp0(fifo, "-") == 0) {
        dump_fp = ws_cwstream_open_stdout(WS_FILE_UNCOMPRESSED, &err);
    } else {
        dump_fp = ws_cwstream_open(fifo, WS_FILE_UNCOMPRESSED, &err);
    }
    if (dump_fp == NULL) {
        ws_warning("Can't open capture output: %s", g_strerror(errno));
        return;
    }
    dump_bytes_written = 0;
    dump_err = 0;

    if (!pcapng_write_section_header_block(dump_fp, NULL, NULL, NULL,
                                           "proxydump (SOCKS5/HTTP proxy capture, no driver)",
                                           (uint64_t)-1, &bytes_written, &err) ||
        !pcapng_write_interface_description_block(dump_fp, NULL,
                                                  "SOCKS5 proxy (loopback)",
                                                  "proxied TCP traffic, synthesised IP packets",
                                                  NULL, NULL, NULL,
                                                  PROXYDUMP_DLT, PROXYDUMP_SNAPLEN,
                                                  &bytes_written, 0, 6, &err)) {
        ws_warning("Can't write pcapng header: %s", g_strerror(err));
        ws_cwstream_close(dump_fp, NULL);
        return;
    }
    ws_cwstream_flush(dump_fp, &err);

    if (!setup_listener(bind_addr, port, &listener)) {
        ws_cwstream_close(dump_fp, NULL);
        return;
    }
    proxy_listen_addr = bind_addr;
    ws_debug("Proxy listening on %s:%u", bind_addr, port);

    if (set_system_proxy && !system_proxy_apply(bind_addr, port)) {
        ws_warning("Could not set the Windows per-user proxy; applications must be configured to use %s:%u manually",
                   bind_addr, (unsigned)port);
    }

#ifdef HAVE_OPENSSL_MITM
    bool mitm_enabled = use_mitm && mitm_init();

    if (use_mitm && !mitm_enabled)
        ws_warning("HTTPS interception unavailable; TLS will be tunnelled encrypted");
#else
    bool mitm_enabled = false;

    (void)mitm_enabled;
    if (use_mitm)
        ws_debug("MITM not compiled in (OpenSSL not found); TLS tunnelled encrypted");
#endif

    while (!extcap_end_application) {
        fd_set read_set, write_set;
        struct timeval timeout;
        GList *link;
        int max_fd = 0;
        int sel;
#if defined(_WIN32)
        (void)max_fd;
#else
        socket_handle_t highest = listener;
#endif

        FD_ZERO(&read_set);
        FD_ZERO(&write_set);
        FD_SET(listener, &read_set);
        for (link = conns; link != NULL; link = link->next) {
            conn_t *conn = link->data;

            if (!conn->client_eof &&
                queue_pending(conn->to_client, conn->to_client_off) < PROXYDUMP_MAX_QUEUE &&
                !(conn->state == CONN_RELAY && conn->upstream_eof))
                FD_SET(conn->client_sock, &read_set);
            if (queue_pending(conn->to_client, conn->to_client_off) > 0)
                FD_SET(conn->client_sock, &write_set);

            if (conn->upstream_sock != INVALID_SOCKET) {
                if (conn->state == CONN_CONNECTING) {
                    FD_SET(conn->upstream_sock, &write_set);
                    FD_SET(conn->upstream_sock, &read_set);
                } else if (conn->state == CONN_RELAY) {
                    if (!conn->upstream_eof &&
                        queue_pending(conn->to_upstream, conn->to_upstream_off) < PROXYDUMP_MAX_QUEUE)
                        FD_SET(conn->upstream_sock, &read_set);
                    if (queue_pending(conn->to_upstream, conn->to_upstream_off) > 0)
                        FD_SET(conn->upstream_sock, &write_set);
                }
            }
            if (conn->state == CONN_BIND_WAIT &&
                conn->bind_sock != INVALID_SOCKET)
                FD_SET(conn->bind_sock, &read_set);
#ifndef _WIN32
            if (conn->client_sock > highest)
                highest = conn->client_sock;
            if (conn->upstream_sock > highest)
                highest = conn->upstream_sock;
            if (conn->bind_sock > highest)
                highest = conn->bind_sock;
#endif
        }

        timeout.tv_sec = 0;
        timeout.tv_usec = 200000;
#ifdef _WIN32
        sel = select(0, &read_set, &write_set, NULL, &timeout);
#else
        max_fd = (int)highest;
        sel = select(max_fd + 1, &read_set, &write_set, NULL, &timeout);
#endif
        if (sel < 0) {
            if (sock_would_block() || errno == EINTR)
                continue;
            ws_warning("select() failed");
            break;
        }
        if (sel == 0)
            continue;

        /* Accept any pending clients. */
        if (FD_ISSET(listener, &read_set)) {
            for (;;) {
                socket_handle_t client = accept(listener, NULL, NULL);
                if (client == INVALID_SOCKET)
                    break;
#if defined(_WIN32)
                if (g_list_length(conns) >= FD_SETSIZE - 4) {
                    closesocket(client);
                    continue;
                }
#endif
                set_nonblocking(client);
                conns = g_list_append(conns, conn_new(client));
            }
        }

        /* Service each connection.  Iterate over a copy because
         * dead connections are unlinked below. */
        GList *snapshot = g_list_copy(conns);
        for (link = snapshot; link != NULL; link = link->next) {
            conn_t *conn = link->data;

            if (conn->upstream_sock != INVALID_SOCKET &&
                conn->state == CONN_CONNECTING &&
                (FD_ISSET(conn->upstream_sock, &read_set) ||
                 FD_ISSET(conn->upstream_sock, &write_set))) {
                conn_finish_connect(conn);
            }

#ifdef HAVE_OPENSSL_MITM
            /* Hand CONNECT conns to a relay thread (raw or MITM). */
            if (!conn->dead && mitm_enabled && !conn->is_bind &&
                !conn->handoff_failed && conn->state == CONN_RELAY &&
                queue_pending(conn->to_upstream,
                              conn->to_upstream_off) == 0) {
                GThread *thr = g_thread_new("proxydump-conn",
                                            conn_relay_thread, conn);

                if (thr != NULL) {
                    g_thread_unref(thr);
                    conns = g_list_remove(conns, conn);
                    conn->handed_off = true;
                    continue;
                }
                conn->handoff_failed = true;
                ws_warning("Can't start relay thread; continuing with plain relay");
            }
#endif

            if (!conn->dead && conn->state == CONN_BIND_WAIT &&
                conn->bind_sock != INVALID_SOCKET &&
                FD_ISSET(conn->bind_sock, &read_set))
                conn_bind_accept(conn);

            if (!conn->dead && FD_ISSET(conn->client_sock, &read_set))
                conn_on_readable(conn, true);
            if (!conn->dead && conn->upstream_sock != INVALID_SOCKET &&
                conn->state == CONN_RELAY &&
                FD_ISSET(conn->upstream_sock, &read_set))
                conn_on_readable(conn, false);

            if (!conn->dead &&
                queue_pending(conn->to_client, conn->to_client_off) > 0 &&
                !flush_queue(conn->client_sock, conn->to_client,
                             &conn->to_client_off))
                conn->dead = true;
            if (!conn->dead && conn->upstream_sock != INVALID_SOCKET &&
                queue_pending(conn->to_upstream, conn->to_upstream_off) > 0 &&
                !flush_queue(conn->upstream_sock, conn->to_upstream,
                             &conn->to_upstream_off))
                conn->dead = true;

            if (!conn->dead)
                conn_maybe_finish(conn);
        }
        g_list_free(snapshot);

        /* Unlink and free dead connections. */
        for (link = conns; link != NULL; ) {
            conn_t *conn = link->data;
            GList *next = link->next;
            if (conn->dead) {
                conns = g_list_delete_link(conns, link);
                conn_free(conn);
            }
            link = next;
        }
    }

    system_proxy_release();

    for (GList *link = conns; link != NULL; link = link->next)
        conn_free(link->data);
    g_list_free(conns);
    closesocket(listener);
    /* Give UDP relay threads a moment to observe their stop flag
     * and finish before the capture file is closed under them. */
    g_usleep(300000);
    ws_cwstream_close(dump_fp, NULL);
    dump_fp = NULL;
}

int main(int argc, char *argv[])
{
    int ret = EXIT_FAILURE;
    int option_idx = 0;
    int result;
    char *err_msg = NULL;
    uint16_t port = 0;
    char *bind_addr = NULL;
    bool set_system_proxy = true;
    bool no_mitm = false;
    extcap_parameters *extcap_conf = g_new0(extcap_parameters, 1);
    char *help_header;

    g_set_prgname(PROXYDUMP_EXTCAP_INTERFACE);
    cmdarg_err_init(extcap_log_cmdarg_err, extcap_log_cmdarg_err);
    extcap_log_init(extcap_conf);
    init_process_policies();

    err_msg = configuration_init(argv[0], "wireshark");
    if (err_msg != NULL) {
        ws_warning("Can't get pathname of directory containing the extcap program: %s.", err_msg);
        g_free(err_msg);
        err_msg = NULL;
    }

    extcap_base_set_util_info(extcap_conf, argv[0],
                              PROXYDUMP_VERSION_MAJOR, PROXYDUMP_VERSION_MINOR,
                              PROXYDUMP_VERSION_RELEASE, NULL);
    extcap_base_register_interface(extcap_conf, PROXYDUMP_EXTCAP_INTERFACE,
                                   "SOCKS5 proxy capture (no driver, no admin)",
                                   PROXYDUMP_DLT, "Raw IP");
    /* Wireshark terminates this process when the capture is stopped
     * and then re-invokes it with --extcap-cleanup-postkill, which is
     * where the saved Windows proxy settings are restored from. */
    extcap_base_register_cleanup_postkill_cb(extcap_conf,
                                             system_proxy_cleanup_postkill);

    help_header = ws_strdup_printf(
        " %s --extcap-interfaces\n"
        " %s --extcap-interface=%s --extcap-dlts\n"
        " %s --extcap-interface=%s --extcap-config\n"
        " %s --extcap-interface=%s --port=%u --fifo=FILENAME --capture\n",
        argv[0], argv[0], PROXYDUMP_EXTCAP_INTERFACE, argv[0],
        PROXYDUMP_EXTCAP_INTERFACE, argv[0], PROXYDUMP_EXTCAP_INTERFACE,
        PROXYDUMP_DEFAULT_PORT);
    extcap_help_add_header(extcap_conf, help_header);
    g_free(help_header);

    extcap_help_add_option(extcap_conf, "--help", "print this help");
    extcap_help_add_option(extcap_conf, "--version", "print the version");
    extcap_help_add_option(extcap_conf, "--port <port>", "loopback proxy listen port");
    extcap_help_add_option(extcap_conf, "--bind <address>", "address to listen on (default loopback)");
    extcap_help_add_option(extcap_conf, "--no-system-proxy", "do not change the per-user Windows proxy settings while capturing");
    extcap_help_add_option(extcap_conf, "--no-mitm", "do not intercept HTTPS (tunnel TLS opaquely)");

    if (argc == 1) {
        help(extcap_conf);
        ret = EXIT_SUCCESS;
        goto end;
    }

    while ((result = ws_getopt_long(argc, argv, ":", longopts, &option_idx)) != -1) {
        switch (result) {
        case OPT_VERSION:
            extcap_version_print(extcap_conf);
            ret = EXIT_SUCCESS;
            goto end;
        case OPT_HELP:
            help(extcap_conf);
            ret = EXIT_SUCCESS;
            goto end;
        case OPT_PORT:
            if (!ws_strtou16(ws_optarg, NULL, &port)) {
                ws_warning("Invalid port: %s", ws_optarg);
                goto end;
            }
            break;
        case OPT_BIND:
            g_free(bind_addr);
            bind_addr = g_strdup(ws_optarg);
            break;
        case OPT_NO_SYSTEM_PROXY:
            set_system_proxy = false;
            break;
        case OPT_NO_MITM:
            no_mitm = true;
            break;
        case ':':
            ws_warning("Option '%s' requires an argument", argv[ws_optind - 1]);
            break;
        default:
            if (!extcap_base_parse_options(extcap_conf,
                    result - EXTCAP_OPT_LIST_INTERFACES, ws_optarg)) {
                ws_warning("Invalid option: %s", argv[ws_optind - 1]);
                goto end;
            }
            break;
        }
    }

    extcap_cmdline_debug(argv, argc);

    if (extcap_base_handle_interface(extcap_conf)) {
        ret = EXIT_SUCCESS;
        goto end;
    }

    if (extcap_conf->show_config) {
        ret = list_config(extcap_conf->interface);
        goto end;
    }

    if (extcap_conf->show_config_option) {
        ret = EXIT_SUCCESS;
        goto end;
    }

    if (extcap_conf->capture) {
        if (g_strcmp0(extcap_conf->interface, PROXYDUMP_EXTCAP_INTERFACE)) {
            ws_warning("ERROR: invalid interface");
            goto end;
        }
        if (extcap_conf->fifo == NULL) {
            ws_warning("ERROR: no output fifo was specified.");
            goto end;
        }
        err_msg = ws_init_sockets();
        if (err_msg != NULL) {
            ws_warning("Error: %s", err_msg);
            goto end;
        }
        if (!extcap_base_register_graceful_shutdown_cb(extcap_conf,
                                                      system_proxy_release)) {
            ws_warning("ERROR: can't register graceful shutdown callback.");
            goto end;
        }
        run_proxy(extcap_conf->fifo,
                  bind_addr != NULL ? bind_addr : PROXYDUMP_DEFAULT_BIND,
                  port != 0 ? port : PROXYDUMP_DEFAULT_PORT,
                  set_system_proxy, !no_mitm);
        ws_cleanup_sockets();
        ret = EXIT_SUCCESS;
    }

end:
    g_free(err_msg);
    g_free(bind_addr);
    extcap_base_cleanup(&extcap_conf);
    return ret;
}

/*
 * Editor modelines  -  https://www.wireshark.org/tools/modelines.html
 *
 * Local variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * vi: set shiftwidth=4 tabstop=8 noexpandtab:
 * :indentSize=4:tabSize=8:noTabs=false:
 */
