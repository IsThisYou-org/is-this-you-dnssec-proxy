#include "ity.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define ITY_NOTIFY_OPCODE 4
#define ITY_NOTIFY_TIMEOUT_MS 3000

int ity_packet_opcode(const uint8_t *query, size_t query_length)
{
    if (!query || query_length < 12)
        return -1;
    return (query[2] >> 3) & 0x0f;
}

static int refused_reply(const uint8_t *query, size_t query_length, uint8_t **out, size_t *out_length)
{
    uint8_t *wire;
    if (!query || query_length < 12)
        return -1;
    wire = malloc(12);
    if (!wire)
        return -1;
    memcpy(wire, query, 12);
    wire[2] = (uint8_t)((wire[2] & 0x79) | 0x80);
    wire[3] = (uint8_t)((wire[3] & 0xf0) | 5);
    wire[4] = 0;
    wire[5] = 0;
    wire[6] = 0;
    wire[7] = 0;
    wire[8] = 0;
    wire[9] = 0;
    wire[10] = 0;
    wire[11] = 0;
    *out = wire;
    *out_length = 12;
    return 0;
}

static int same_ip(const struct sockaddr_storage *left, const struct sockaddr_storage *right)
{
    const struct sockaddr_storage *a = left;
    const struct sockaddr_storage *b = right;
    struct sockaddr_storage mapped_a;
    struct sockaddr_storage mapped_b;
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)a;
        if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
            struct sockaddr_in *in = (struct sockaddr_in *)&mapped_a;
            memset(&mapped_a, 0, sizeof mapped_a);
            in->sin_family = AF_INET;
            memcpy(&in->sin_addr, in6->sin6_addr.s6_addr + 12, 4);
            a = &mapped_a;
        }
    }
    if (b->ss_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)b;
        if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
            struct sockaddr_in *in = (struct sockaddr_in *)&mapped_b;
            memset(&mapped_b, 0, sizeof mapped_b);
            in->sin_family = AF_INET;
            memcpy(&in->sin_addr, in6->sin6_addr.s6_addr + 12, 4);
            b = &mapped_b;
        }
    }
    if (a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return memcmp(&x->sin6_addr, &y->sin6_addr, 16) == 0;
    }
    return 0;
}

static ity_zone *zone_for_notify(ity_config *cfg, const ldns_rdf *qname)
{
    if (!cfg || !qname)
        return NULL;
    for (int i = 0; i < cfg->nzones; i++) {
        if (ldns_dname_compare(qname, cfg->zones[i].apex) == 0)
            return &cfg->zones[i];
    }
    return NULL;
}

static int sender_allowed(const ity_zone *zone, const struct sockaddr_storage *peer)
{
    if (!zone || !peer)
        return 0;
    for (int i = 0; i < zone->nnotify; i++) {
        if (same_ip(&zone->notify_from[i].addr, peer))
            return 1;
    }
    return 0;
}

static int wait_fd(int fd, short events, int timeout_ms)
{
    struct pollfd pfd;
    int rc;
    pfd.fd = fd;
    pfd.events = events;
    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

static int knot_addr(ity_upstream *up)
{
    struct sockaddr_in *in = (struct sockaddr_in *)&up->addr;
    memset(up, 0, sizeof *up);
    in->sin_family = AF_INET;
    in->sin_port = htons(ITY_KNOT_PORT);
    if (inet_pton(AF_INET, ITY_KNOT_ADDR, &in->sin_addr) != 1)
        return -1;
    up->length = sizeof *in;
    return 0;
}

static int forward_udp(const uint8_t *query, size_t query_length, uint8_t **out, size_t *out_length)
{
    ity_upstream knot;
    int fd;
    uint8_t *buf;
    if (knot_addr(&knot) != 0)
        return -1;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (connect(fd, (struct sockaddr *)&knot.addr, knot.length) < 0) {
        close(fd);
        return -1;
    }
    if (send(fd, query, query_length, 0) != (ssize_t)query_length) {
        close(fd);
        return -1;
    }
    buf = malloc(65535);
    if (!buf) {
        close(fd);
        return -1;
    }
    if (wait_fd(fd, POLLIN, ITY_NOTIFY_TIMEOUT_MS) <= 0) {
        free(buf);
        close(fd);
        return -1;
    }
    ssize_t n = recv(fd, buf, 65535, 0);
    close(fd);
    if (n < 12) {
        free(buf);
        return -1;
    }
    *out = buf;
    *out_length = (size_t)n;
    return 0;
}

static int read_full(int fd, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n;
        if (wait_fd(fd, POLLIN, ITY_NOTIFY_TIMEOUT_MS) <= 0)
            return -1;
        n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static int write_full(int fd, const uint8_t *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int forward_tcp(const uint8_t *query, size_t query_length, uint8_t **out, size_t *out_length)
{
    ity_upstream knot;
    int fd;
    uint8_t lenb[2];
    uint8_t *buf;
    size_t n;
    if (query_length > 65535 || knot_addr(&knot) != 0)
        return -1;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (connect(fd, (struct sockaddr *)&knot.addr, knot.length) < 0) {
        close(fd);
        return -1;
    }
    lenb[0] = (uint8_t)(query_length >> 8);
    lenb[1] = (uint8_t)query_length;
    if (write_full(fd, lenb, 2) != 0 || write_full(fd, query, query_length) != 0 || read_full(fd, lenb, 2) != 0) {
        close(fd);
        return -1;
    }
    n = ((size_t)lenb[0] << 8) | lenb[1];
    if (n < 12 || n > 65535) {
        close(fd);
        return -1;
    }
    buf = malloc(n);
    if (!buf || read_full(fd, buf, n) != 0) {
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);
    *out = buf;
    *out_length = n;
    return 0;
}

int ity_notify(ity_config *cfg, const uint8_t *query, size_t query_length, const struct sockaddr_storage *peer,
               socklen_t peerlen, int udp, uint8_t **out, size_t *out_length)
{
    ldns_pkt *parsed = NULL;
    ldns_rr *question;
    ity_zone *zone;
    (void)peerlen;
    *out = NULL;
    *out_length = 0;
    if (!query || query_length < 12)
        return -1;
    if (!cfg || ldns_wire2pkt(&parsed, query, query_length) != LDNS_STATUS_OK || !parsed)
        return refused_reply(query, query_length, out, out_length);
    if (ldns_pkt_qdcount(parsed) != 1) {
        ldns_pkt_free(parsed);
        return refused_reply(query, query_length, out, out_length);
    }
    question = ldns_rr_list_rr(ldns_pkt_question(parsed), 0);
    zone = question ? zone_for_notify(cfg, ldns_rr_owner(question)) : NULL;
    if (!zone || !zone->local_copy || !sender_allowed(zone, peer)) {
        ldns_pkt_free(parsed);
        return refused_reply(query, query_length, out, out_length);
    }
    ldns_pkt_free(parsed);
    if (udp)
        return forward_udp(query, query_length, out, out_length);
    return forward_tcp(query, query_length, out, out_length);
}
