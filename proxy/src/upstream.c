#include "ity.h"

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int remaining_ms(const struct timespec *start, int budget_ms)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long ms = (now.tv_sec - start->tv_sec) * 1000 + (now.tv_nsec - start->tv_nsec) / 1000000;
    if (ms >= budget_ms)
        return 0;
    return budget_ms - (int)ms;
}

static int wait_read(int fd, int timeout_ms)
{
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    int rc;
    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

static int read_full(int fd, uint8_t *buf, size_t len, int timeout_ms)
{
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    size_t got = 0;
    while (got < len) {
        int left = remaining_ms(&start, timeout_ms);
        if (left <= 0)
            return -1;
        if (wait_read(fd, left) <= 0)
            return -1;
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static int exchange(const ity_upstream *up, const uint8_t *qwire, size_t qlen, uint16_t qid, int tcp, uint8_t **resp,
                    size_t *resplen, int *truncated)
{
    int fd = socket(up->addr.ss_family, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    uint8_t *buf = NULL;
    *truncated = 0;
    if (fd < 0)
        return -1;
    if (connect(fd, (const struct sockaddr *)&up->addr, up->length) < 0) {
        close(fd);
        return -1;
    }
    if (tcp) {
        uint8_t lenb[2] = {(uint8_t)(qlen >> 8), (uint8_t)qlen};
        if (send(fd, lenb, 2, MSG_NOSIGNAL) != 2 || send(fd, qwire, qlen, MSG_NOSIGNAL) != (ssize_t)qlen) {
            close(fd);
            return -1;
        }
        if (read_full(fd, lenb, 2, ITY_UPSTREAM_TIMEOUT_MS) != 0) {
            close(fd);
            return -1;
        }
        size_t n = ((size_t)lenb[0] << 8) | lenb[1];
        if (n < 12 || n > 65535) {
            close(fd);
            return -1;
        }
        buf = malloc(n);
        if (!buf || read_full(fd, buf, n, ITY_UPSTREAM_TIMEOUT_MS) != 0) {
            free(buf);
            close(fd);
            return -1;
        }
        *resp = buf;
        *resplen = n;
        close(fd);
    } else {
        if (send(fd, qwire, qlen, 0) != (ssize_t)qlen) {
            close(fd);
            return -1;
        }
        buf = malloc(65535);
        if (!buf) {
            close(fd);
            return -1;
        }
        struct timespec start;
        clock_gettime(CLOCK_MONOTONIC, &start);
        ssize_t n = -1;
        while (remaining_ms(&start, ITY_UPSTREAM_TIMEOUT_MS) > 0) {
            int left = remaining_ms(&start, ITY_UPSTREAM_TIMEOUT_MS);
            if (wait_read(fd, left) <= 0)
                break;
            n = recv(fd, buf, 65535, 0);
            if (n >= 12 && buf[0] == (uint8_t)(qid >> 8) && buf[1] == (uint8_t)qid)
                break;
            n = -1;
        }
        close(fd);
        if (n < 12) {
            free(buf);
            return -1;
        }
        *truncated = (buf[2] & 0x02) != 0;
        *resp = buf;
        *resplen = (size_t)n;
    }
    return 0;
}

ldns_pkt *ity_upstream_query(ity_zone *zone, const ldns_rdf *qname, ldns_rr_type qtype)
{
    if (!zone || zone->nupstreams <= 0)
        return NULL;
    ldns_rdf *name = ldns_rdf_clone(qname);
    ldns_pkt *query = name ? ldns_pkt_query_new(name, qtype, LDNS_RR_CLASS_IN, 0) : NULL;
    if (!query) {
        ldns_rdf_deep_free(name);
        return NULL;
    }
    uint16_t qid = 0;
    if (getrandom(&qid, sizeof qid, 0) != (ssize_t)sizeof qid)
        qid = (uint16_t)time(NULL);
    if (qid == 0)
        qid = 1;
    ldns_pkt_set_id(query, qid);
    ldns_pkt_set_edns_udp_size(query, 4096);
    uint8_t *wire = NULL;
    size_t wirelen = 0;
    if (ldns_pkt2wire(&wire, query, &wirelen) != LDNS_STATUS_OK) {
        ldns_pkt_free(query);
        return NULL;
    }
    ldns_pkt_free(query);

    ldns_pkt *best = NULL;
    for (int i = 0; i < zone->nupstreams; i++) {
        uint8_t *resp = NULL;
        size_t resplen = 0;
        int truncated = 0;
        int rc = exchange(&zone->upstream[i], wire, wirelen, qid, 0, &resp, &resplen, &truncated);
        if (rc == 0 && truncated) {
            free(resp);
            resp = NULL;
            rc = exchange(&zone->upstream[i], wire, wirelen, qid, 1, &resp, &resplen, &truncated);
        } else if (rc != 0) {
            rc = exchange(&zone->upstream[i], wire, wirelen, qid, 1, &resp, &resplen, &truncated);
        }
        if (rc != 0)
            continue;
        ldns_pkt *pkt = NULL;
        if (ldns_wire2pkt(&pkt, resp, resplen) != LDNS_STATUS_OK || ldns_pkt_id(pkt) != qid) {
            ldns_pkt_free(pkt);
            free(resp);
            continue;
        }
        free(resp);
        ldns_pkt_rcode rcode = ldns_pkt_get_rcode(pkt);
        if (rcode == LDNS_RCODE_SERVFAIL || rcode == LDNS_RCODE_REFUSED) {
            ldns_pkt_free(pkt);
            continue;
        }
        best = pkt;
        break;
    }
    free(wire);
    return best;
}
