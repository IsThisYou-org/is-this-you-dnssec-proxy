#include "ity.h"

#include "rtt.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

/* One measurement record per zone and upstream address. The config object
 * is immutable and shared, so the smoothed times live here and outlast a
 * reload of the same addresses.
 */
#define ITY_HEALTH_SLOTS 512

struct ity_peer {
    int used;
    unsigned last_seen;
    char name[256];
    struct sockaddr_storage addr;
    socklen_t length;
    ity_rtt rtt;
    int down;
    int have_serial;
    uint32_t serial;
    int behind;
};

static struct ity_peer g_peers[ITY_HEALTH_SLOTS];
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_sweep;
static pthread_t g_health;
static int g_health_started;

static int remaining_ms(const struct timespec *deadline)
{
    struct timespec now;
    long ms;
    clock_gettime(CLOCK_MONOTONIC, &now);
    ms = (deadline->tv_sec - now.tv_sec) * 1000L + (deadline->tv_nsec - now.tv_nsec) / 1000000L;
    if (ms < 0)
        return 0;
    if (ms > INT_MAX)
        return INT_MAX;
    return (int)ms;
}

static void deadline_after(struct timespec *deadline, int timeout_ms)
{
    clock_gettime(CLOCK_MONOTONIC, deadline);
    deadline->tv_sec += timeout_ms / 1000;
    deadline->tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec += 1;
        deadline->tv_nsec -= 1000000000L;
    }
}

static int elapsed_us(const struct timespec *start)
{
    struct timespec now;
    long us;
    clock_gettime(CLOCK_MONOTONIC, &now);
    us = (now.tv_sec - start->tv_sec) * 1000000L + (now.tv_nsec - start->tv_nsec) / 1000L;
    if (us < 1)
        return 1;
    if (us > 10000000L)
        return 10000000;
    return (int)us;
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
    if (rc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (pfd.revents & events) == 0)
        return -1;
    return rc;
}

static int connect_deadline(int fd, const struct sockaddr *addr, socklen_t len, const struct timespec *deadline)
{
    int flags = fcntl(fd, F_GETFL, 0);
    int rc;
    if (flags < 0)
        return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;
    rc = connect(fd, addr, len);
    if (rc < 0 && errno != EINPROGRESS) {
        fcntl(fd, F_SETFL, flags);
        return -1;
    }
    if (rc < 0) {
        int left = remaining_ms(deadline);
        int err = 0;
        socklen_t errlen = sizeof err;
        if (left <= 0 || wait_fd(fd, POLLOUT, left) <= 0) {
            fcntl(fd, F_SETFL, flags);
            return -1;
        }
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0 || err != 0) {
            fcntl(fd, F_SETFL, flags);
            return -1;
        }
    }
    return fcntl(fd, F_SETFL, flags);
}

static int read_full(int fd, uint8_t *buf, size_t len, const struct timespec *deadline)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n;
        int left = remaining_ms(deadline);
        if (left <= 0)
            return -1;
        if (wait_fd(fd, POLLIN, left) <= 0)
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

static int write_full(int fd, const uint8_t *buf, size_t len, const struct timespec *deadline)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n;
        int left = remaining_ms(deadline);
        if (left <= 0)
            return -1;
        if (wait_fd(fd, POLLOUT, left) <= 0)
            return -1;
        n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        sent += (size_t)n;
    }
    return 0;
}

/* UDP is one datagram. TCP is a 2-byte length and then the message.
 * *truncated is set only for a UDP answer with the TC bit.
 */
static int exchange(const ity_upstream *up, const uint8_t *qwire, size_t qlen, uint16_t qid, int tcp,
                    const struct timespec *deadline, uint8_t **resp, size_t *resplen, int *truncated)
{
    int fd = socket(up->addr.ss_family, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    uint8_t *buf = NULL;
    *truncated = 0;
    *resp = NULL;
    *resplen = 0;
    if (fd < 0)
        return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (connect_deadline(fd, (const struct sockaddr *)&up->addr, up->length, deadline) < 0) {
        close(fd);
        return -1;
    }
    if (tcp) {
        uint8_t lenb[2] = {(uint8_t)(qlen >> 8), (uint8_t)qlen};
        size_t n;
        if (write_full(fd, lenb, 2, deadline) != 0 || write_full(fd, qwire, qlen, deadline) != 0) {
            close(fd);
            return -1;
        }
        if (read_full(fd, lenb, 2, deadline) != 0) {
            close(fd);
            return -1;
        }
        n = ((size_t)lenb[0] << 8) | lenb[1];
        if (n < 12 || n > 65535) {
            close(fd);
            return -1;
        }
        buf = malloc(n);
        if (!buf || read_full(fd, buf, n, deadline) != 0) {
            free(buf);
            close(fd);
            return -1;
        }
        close(fd);
        *resp = buf;
        *resplen = n;
        return 0;
    }
    if (send(fd, qwire, qlen, 0) != (ssize_t)qlen) {
        close(fd);
        return -1;
    }
    buf = malloc(65535);
    if (!buf) {
        close(fd);
        return -1;
    }
    for (;;) {
        ssize_t n;
        int left = remaining_ms(deadline);
        if (left <= 0)
            break;
        if (wait_fd(fd, POLLIN, left) <= 0)
            break;
        n = recv(fd, buf, 65535, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            break;
        }
        if (n >= 12 && buf[0] == (uint8_t)(qid >> 8) && buf[1] == (uint8_t)qid) {
            *truncated = (buf[2] & 0x02) != 0;
            *resp = buf;
            *resplen = (size_t)n;
            close(fd);
            return 0;
        }
    }
    free(buf);
    close(fd);
    return -1;
}

static int tcp_timeout_ms(int udp_timeout_ms)
{
    int ms = udp_timeout_ms * ITY_TCP_TIMEOUT_NUM;
    if (ms < ITY_TCP_TIMEOUT_FLOOR_MS)
        ms = ITY_TCP_TIMEOUT_FLOOR_MS;
    if (ms > ITY_RTO_MAX_US / 1000)
        ms = ITY_RTO_MAX_US / 1000;
    return ms;
}

static int build_query(const ldns_rdf *qname, ldns_rr_type qtype, uint16_t *qid, uint8_t **wire, size_t *wirelen)
{
    ldns_rdf *name = ldns_rdf_clone(qname);
    ldns_pkt *query = name ? ldns_pkt_query_new(name, qtype, LDNS_RR_CLASS_IN, 0) : NULL;
    uint16_t id = 0;
    ldns_status status;
    *wire = NULL;
    *wirelen = 0;
    *qid = 0;
    if (!query) {
        ldns_rdf_deep_free(name);
        return -1;
    }
    if (getrandom(&id, sizeof id, 0) != (ssize_t)sizeof id)
        id = (uint16_t)time(NULL);
    if (id == 0)
        id = 1;
    ldns_pkt_set_id(query, id);
    ldns_pkt_set_edns_udp_size(query, 4096);
    status = ldns_pkt2wire(wire, query, wirelen);
    ldns_pkt_free(query);
    if (status != LDNS_STATUS_OK) {
        free(*wire);
        *wire = NULL;
        return -1;
    }
    *qid = id;
    return 0;
}

static int ask(const ity_upstream *up, const uint8_t *qwire, size_t qlen, uint16_t qid, int tcp, int timeout_ms,
               ldns_pkt **pkt, int *truncated, int *sample_us)
{
    struct timespec start;
    struct timespec deadline;
    uint8_t *resp = NULL;
    size_t resplen = 0;
    ldns_pkt *parsed = NULL;
    *pkt = NULL;
    *truncated = 0;
    *sample_us = 0;
    clock_gettime(CLOCK_MONOTONIC, &start);
    deadline_after(&deadline, timeout_ms);
    if (exchange(up, qwire, qlen, qid, tcp, &deadline, &resp, &resplen, truncated) != 0)
        return -1;
    *sample_us = elapsed_us(&start);
    if (ldns_wire2pkt(&parsed, resp, resplen) != LDNS_STATUS_OK || !parsed || ldns_pkt_id(parsed) != qid) {
        ldns_pkt_free(parsed);
        free(resp);
        return -1;
    }
    free(resp);
    *pkt = parsed;
    return 0;
}

static int same_addr(const struct sockaddr_storage *left, socklen_t left_len, const struct sockaddr_storage *right,
                     socklen_t right_len)
{
    if (left->ss_family != right->ss_family)
        return 0;
    if (left->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)left;
        const struct sockaddr_in *b = (const struct sockaddr_in *)right;
        return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
    }
    if (left->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)left;
        const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)right;
        return a->sin6_port == b->sin6_port && memcmp(&a->sin6_addr, &b->sin6_addr, 16) == 0;
    }
    return left_len == right_len && memcmp(left, right, left_len) == 0;
}

/* The caller holds g_mu. */
static struct ity_peer *peer_get(const ity_zone *zone, const ity_upstream *up)
{
    struct ity_peer *free_slot = NULL;
    if (!zone->name || strlen(zone->name) >= sizeof g_peers[0].name)
        return NULL;
    for (int i = 0; i < ITY_HEALTH_SLOTS; i++) {
        struct ity_peer *peer = &g_peers[i];
        if (!peer->used) {
            if (!free_slot)
                free_slot = peer;
            continue;
        }
        if (strcmp(peer->name, zone->name) == 0 && same_addr(&peer->addr, peer->length, &up->addr, up->length)) {
            peer->last_seen = g_sweep;
            return peer;
        }
    }
    if (!free_slot)
        return NULL;
    memset(free_slot, 0, sizeof *free_slot);
    ity_rtt_init(&free_slot->rtt);
    free_slot->used = 1;
    free_slot->last_seen = g_sweep;
    memcpy(free_slot->name, zone->name, strlen(zone->name) + 1);
    memcpy(&free_slot->addr, &up->addr, up->length);
    free_slot->length = up->length;
    return free_slot;
}

static uint32_t random_u32(void)
{
    uint32_t value = 0;
    if (getrandom(&value, sizeof value, 0) == (ssize_t)sizeof value)
        return value;
    return (uint32_t)time(NULL);
}

static int choose_upstream(ity_zone *zone, const int *tried, int *timeout_ms)
{
    int n = zone->nupstreams;
    ity_choice choices[ITY_UPSTREAM_MAX];
    int down[ITY_UPSTREAM_MAX];
    int have[ITY_UPSTREAM_MAX];
    uint32_t serials[ITY_UPSTREAM_MAX];
    ity_rtt snapshot[ITY_UPSTREAM_MAX];
    uint32_t best = 0;
    int any = 0;
    int idx;
    if (n < 1 || n > ITY_UPSTREAM_MAX)
        return -1;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < n; i++) {
        struct ity_peer *peer = peer_get(zone, &zone->upstream[i]);
        if (!peer) {
            ity_rtt_init(&snapshot[i]);
            down[i] = 0;
            have[i] = 0;
            serials[i] = 0;
            continue;
        }
        snapshot[i] = peer->rtt;
        down[i] = peer->down;
        have[i] = peer->have_serial;
        serials[i] = peer->serial;
    }
    pthread_mutex_unlock(&g_mu);
    for (int i = 0; i < n; i++) {
        if (down[i] || !have[i])
            continue;
        if (!any || ity_serial_cmp(serials[i], best) > 0) {
            best = serials[i];
            any = 1;
        }
    }
    for (int i = 0; i < n; i++) {
        int stale = any && have[i] && ity_serial_behind(serials[i], best);
        choices[i].eligible = !tried[i] && !down[i] && !stale;
        choices[i].select_us = snapshot[i].select_us;
    }
    idx = ity_rtt_select(choices, n, random_u32());
    if (idx >= 0)
        *timeout_ms = ity_rtt_timeout_ms(&snapshot[idx]);
    return idx;
}

static void note_result(ity_zone *zone, int index, int ok, int sample_us)
{
    pthread_mutex_lock(&g_mu);
    struct ity_peer *peer = peer_get(zone, &zone->upstream[index]);
    if (peer) {
        if (ok)
            ity_rtt_success(&peer->rtt, sample_us);
        else
            ity_rtt_failure(&peer->rtt);
    }
    pthread_mutex_unlock(&g_mu);
}

static int response_ok(const ldns_pkt *pkt)
{
    ldns_pkt_rcode rcode;
    if (!pkt)
        return 0;
    rcode = ldns_pkt_get_rcode(pkt);
    return rcode != LDNS_RCODE_SERVFAIL && rcode != LDNS_RCODE_REFUSED;
}

ldns_pkt *ity_upstream_query(ity_zone *zone, const ldns_rdf *qname, ldns_rr_type qtype)
{
    uint8_t *wire = NULL;
    size_t wirelen = 0;
    uint16_t qid = 0;
    int tried[ITY_UPSTREAM_MAX];
    ldns_pkt *best = NULL;
    if (!zone || zone->nupstreams <= 0 || zone->nupstreams > ITY_UPSTREAM_MAX)
        return NULL;
    if (build_query(qname, qtype, &qid, &wire, &wirelen) != 0)
        return NULL;
    memset(tried, 0, sizeof tried);
    for (int attempt = 0; attempt < zone->nupstreams; attempt++) {
        int timeout_ms = 0;
        int idx = choose_upstream(zone, tried, &timeout_ms);
        int truncated = 0;
        int sample_us = 0;
        ldns_pkt *pkt = NULL;
        int rc;
        if (idx < 0)
            break;
        tried[idx] = 1;
        rc = ask(&zone->upstream[idx], wire, wirelen, qid, 0, timeout_ms, &pkt, &truncated, &sample_us);
        if (rc == 0 && truncated) {
            int ignored_trunc = 0;
            int ignored_sample = 0;
            ldns_pkt_free(pkt);
            pkt = NULL;
            rc = ask(&zone->upstream[idx], wire, wirelen, qid, 1, tcp_timeout_ms(timeout_ms), &pkt, &ignored_trunc,
                     &ignored_sample);
        }
        if (rc != 0 || !response_ok(pkt)) {
            ldns_pkt_free(pkt);
            note_result(zone, idx, 0, 0);
            continue;
        }
        note_result(zone, idx, 1, sample_us);
        best = pkt;
        break;
    }
    free(wire);
    return best;
}

static void format_upstream(const ity_upstream *up, char *buf, size_t buflen)
{
    char host[NI_MAXHOST];
    char serv[NI_MAXSERV];
    if (getnameinfo((const struct sockaddr *)&up->addr, up->length, host, sizeof host, serv, sizeof serv,
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        snprintf(buf, buflen, "unknown");
        return;
    }
    if (up->addr.ss_family == AF_INET6)
        snprintf(buf, buflen, "[%s]:%s", host, serv);
    else
        snprintf(buf, buflen, "%s:%s", host, serv);
}

static int soa_serial(const ldns_pkt *pkt, const ldns_rdf *apex, uint32_t *serial)
{
    ldns_rr_list *answers;
    if (!pkt || !ldns_pkt_aa(pkt) || ldns_pkt_get_rcode(pkt) != LDNS_RCODE_NOERROR)
        return -1;
    answers = ldns_pkt_answer(pkt);
    if (!answers)
        return -1;
    for (size_t i = 0; i < ldns_rr_list_rr_count(answers); i++) {
        ldns_rr *rr = ldns_rr_list_rr(answers, i);
        if (ldns_rr_get_type(rr) != LDNS_RR_TYPE_SOA || ldns_rr_rd_count(rr) < 3)
            continue;
        if (ldns_dname_compare(ldns_rr_owner(rr), apex) != 0)
            continue;
        *serial = ldns_rdf2native_int32(ldns_rr_rdf(rr, 2));
        return 0;
    }
    return -1;
}

static void note_health(ity_zone *zone, int index, int ok, int sample_us, uint32_t serial)
{
    char label[NI_MAXHOST + NI_MAXSERV + 4];
    int log_down = 0;
    int log_up = 0;
    format_upstream(&zone->upstream[index], label, sizeof label);
    pthread_mutex_lock(&g_mu);
    struct ity_peer *peer = peer_get(zone, &zone->upstream[index]);
    if (peer) {
        int was_down = peer->down;
        if (ok) {
            ity_rtt_success(&peer->rtt, sample_us);
            peer->down = 0;
            peer->have_serial = 1;
            peer->serial = serial;
            if (was_down)
                log_up = 1;
        } else {
            ity_rtt_failure(&peer->rtt);
            peer->down = 1;
            peer->behind = 0;
            if (!was_down)
                log_down = 1;
        }
    }
    pthread_mutex_unlock(&g_mu);
    if (log_down)
        ity_log(LOG_WARNING, "upstream %s for %s is down", label, zone->name);
    if (log_up)
        ity_log(LOG_NOTICE, "upstream %s for %s is up", label, zone->name);
}

struct serial_note {
    int behind;
    uint32_t serial;
    uint32_t newest;
    char label[NI_MAXHOST + NI_MAXSERV + 4];
};

static void note_serials(ity_zone *zone)
{
    int n = zone->nupstreams;
    struct serial_note notes[ITY_UPSTREAM_MAX];
    int nnotes = 0;
    int have[ITY_UPSTREAM_MAX];
    uint32_t serials[ITY_UPSTREAM_MAX];
    int down[ITY_UPSTREAM_MAX];
    uint32_t newest = 0;
    int any = 0;
    if (n < 1 || n > ITY_UPSTREAM_MAX)
        return;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < n; i++) {
        struct ity_peer *peer = peer_get(zone, &zone->upstream[i]);
        have[i] = peer && peer->have_serial;
        serials[i] = peer ? peer->serial : 0;
        down[i] = !peer || peer->down;
    }
    for (int i = 0; i < n; i++) {
        if (down[i] || !have[i])
            continue;
        if (!any || ity_serial_cmp(serials[i], newest) > 0) {
            newest = serials[i];
            any = 1;
        }
    }
    for (int i = 0; i < n; i++) {
        struct ity_peer *peer = peer_get(zone, &zone->upstream[i]);
        int behind;
        if (!peer)
            continue;
        if (peer->down) {
            peer->behind = 0;
            continue;
        }
        behind = any && peer->have_serial && ity_serial_behind(peer->serial, newest);
        if (behind == peer->behind)
            continue;
        peer->behind = behind;
        if (nnotes < ITY_UPSTREAM_MAX) {
            notes[nnotes].behind = behind;
            notes[nnotes].serial = peer->serial;
            notes[nnotes].newest = newest;
            format_upstream(&zone->upstream[i], notes[nnotes].label, sizeof notes[nnotes].label);
            nnotes++;
        }
    }
    pthread_mutex_unlock(&g_mu);
    for (int i = 0; i < nnotes; i++) {
        if (notes[i].behind)
            ity_log(LOG_WARNING, "upstream %s for %s serial %u is behind %u", notes[i].label, zone->name,
                    notes[i].serial, notes[i].newest);
        else
            ity_log(LOG_NOTICE, "upstream %s for %s serial %u has caught up", notes[i].label, zone->name,
                    notes[i].serial);
    }
}

static void touch_peer(ity_zone *zone, int index)
{
    pthread_mutex_lock(&g_mu);
    peer_get(zone, &zone->upstream[index]);
    pthread_mutex_unlock(&g_mu);
}

static void probe(ity_zone *zone, int index)
{
    uint8_t *wire = NULL;
    size_t wirelen = 0;
    uint16_t qid = 0;
    ldns_pkt *pkt = NULL;
    int truncated = 0;
    int sample_us = 0;
    int rc;
    uint32_t serial = 0;
    if (build_query(zone->apex, LDNS_RR_TYPE_SOA, &qid, &wire, &wirelen) != 0) {
        touch_peer(zone, index);
        return;
    }
    rc = ask(&zone->upstream[index], wire, wirelen, qid, 0, ITY_HEALTH_TIMEOUT_MS, &pkt, &truncated, &sample_us);
    if (rc == 0 && truncated) {
        int ignored_trunc = 0;
        int ignored_sample = 0;
        ldns_pkt_free(pkt);
        pkt = NULL;
        rc = ask(&zone->upstream[index], wire, wirelen, qid, 1, tcp_timeout_ms(ITY_HEALTH_TIMEOUT_MS), &pkt,
                 &ignored_trunc, &ignored_sample);
    }
    free(wire);
    if (rc == 0 && soa_serial(pkt, zone->apex, &serial) == 0)
        note_health(zone, index, 1, sample_us, serial);
    else
        note_health(zone, index, 0, 0, 0);
    ldns_pkt_free(pkt);
}

static void forget_idle_peers(void)
{
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < ITY_HEALTH_SLOTS; i++) {
        if (g_peers[i].used && g_peers[i].last_seen != g_sweep)
            g_peers[i].used = 0;
    }
    pthread_mutex_unlock(&g_mu);
}

static void sweep(void)
{
    ity_config *cfg = ity_config_acquire();
    if (!cfg)
        return;
    pthread_mutex_lock(&g_mu);
    g_sweep++;
    if (g_sweep == 0)
        g_sweep = 1;
    pthread_mutex_unlock(&g_mu);
    for (int zi = 0; zi < cfg->nzones && !ity_stopping(); zi++) {
        ity_zone *zone = &cfg->zones[zi];
        for (int ui = 0; ui < zone->nupstreams && !ity_stopping(); ui++)
            probe(zone, ui);
        if (!ity_stopping())
            note_serials(zone);
    }
    forget_idle_peers();
    ity_config_release(cfg);
}

static void *health_main(void *arg)
{
    (void)arg;
    while (!ity_stopping()) {
        for (int i = 0; i < ITY_HEALTH_INTERVAL_S && !ity_stopping(); i++)
            sleep(1);
        if (ity_stopping())
            break;
        sweep();
    }
    return NULL;
}

int ity_upstream_start(void)
{
    sweep();
    if (ity_stopping())
        return 0;
    if (pthread_create(&g_health, NULL, health_main, NULL) != 0) {
        ity_log(LOG_ERR, "upstream health thread did not start");
        return -1;
    }
    g_health_started = 1;
    return 0;
}

void ity_upstream_join(void)
{
    if (!g_health_started)
        return;
    pthread_join(g_health, NULL);
    g_health_started = 0;
}
