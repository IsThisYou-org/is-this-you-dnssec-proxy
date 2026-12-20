#include "ity.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

#define ITY_WORKERS 8
#define ITY_QUEUE 64

struct job {
    int tcp;
    int fd;
    uint8_t *data;
    size_t len;
    struct sockaddr_storage peer;
    socklen_t peerlen;
};

static struct job g_queue[ITY_QUEUE];
static int g_qhead;
static int g_qcount;
static pthread_mutex_t g_qmu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_qcv = PTHREAD_COND_INITIALIZER;
static volatile sig_atomic_t g_stop;
static int g_wake[2] = {-1, -1};

static void on_signal(int signo)
{
    unsigned char byte = 1;
    (void)signo;
    g_stop = 1;
    if (g_wake[1] >= 0) {
        ssize_t n = write(g_wake[1], &byte, 1);
        (void)n;
    }
}

void ity_install_signals(void)
{
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_signal;
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);
    action.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &action, NULL);
    if (g_wake[0] < 0)
        pipe(g_wake);
}

int ity_stopping(void)
{
    return g_stop != 0;
}

static int enqueue(struct job job)
{
    int rc = -1;
    pthread_mutex_lock(&g_qmu);
    if (g_qcount < ITY_QUEUE) {
        g_queue[(g_qhead + g_qcount) % ITY_QUEUE] = job;
        g_qcount++;
        pthread_cond_signal(&g_qcv);
        rc = 0;
    }
    pthread_mutex_unlock(&g_qmu);
    return rc;
}

static int read_full(int fd, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n == 0)
            return -1;
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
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

static int answer_query(ity_config *cfg, const uint8_t *query, size_t query_length, const struct sockaddr_storage *peer,
                        socklen_t peerlen, int udp, uint8_t **out, size_t *out_length)
{
    if (ity_packet_opcode(query, query_length) == 4)
        return ity_notify(cfg, query, query_length, peer, peerlen, udp, out, out_length);
    return ity_answer(cfg, query, query_length, out, out_length, udp);
}

static void handle_udp(struct job *job)
{
    uint8_t *out = NULL;
    size_t outlen = 0;
    ity_config *cfg = ity_config_acquire();
    if (answer_query(cfg, job->data, job->len, &job->peer, job->peerlen, 1, &out, &outlen) == 0 && out)
        sendto(job->fd, out, outlen, 0, (struct sockaddr *)&job->peer, job->peerlen);
    ity_config_release(cfg);
    free(out);
    free(job->data);
}

static void handle_tcp(int fd, const struct sockaddr_storage *peer, socklen_t peerlen)
{
    struct timeval tv = {.tv_sec = 5, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    for (;;) {
        uint8_t lenb[2];
        uint8_t *query = NULL;
        uint8_t *out = NULL;
        size_t outlen = 0;
        size_t qlen;
        ity_config *cfg;
        if (read_full(fd, lenb, 2) != 0)
            break;
        qlen = ((size_t)lenb[0] << 8) | lenb[1];
        if (qlen < 12 || qlen > 65535)
            break;
        query = malloc(qlen);
        if (!query || read_full(fd, query, qlen) != 0) {
            free(query);
            break;
        }
        cfg = ity_config_acquire();
        if (answer_query(cfg, query, qlen, peer, peerlen, 0, &out, &outlen) == 0 && out && outlen <= 65535) {
            uint8_t prefix[2] = {(uint8_t)(outlen >> 8), (uint8_t)outlen};
            if (write_full(fd, prefix, 2) != 0 || write_full(fd, out, outlen) != 0) {
                free(query);
                free(out);
                ity_config_release(cfg);
                break;
            }
        }
        ity_config_release(cfg);
        free(query);
        free(out);
    }
    close(fd);
}

static void *worker(void *arg)
{
    (void)arg;
    for (;;) {
        struct job job;
        pthread_mutex_lock(&g_qmu);
        while (g_qcount == 0 && !g_stop)
            pthread_cond_wait(&g_qcv, &g_qmu);
        if (g_qcount == 0 && g_stop) {
            pthread_mutex_unlock(&g_qmu);
            break;
        }
        job = g_queue[g_qhead];
        g_qhead = (g_qhead + 1) % ITY_QUEUE;
        g_qcount--;
        pthread_mutex_unlock(&g_qmu);
        if (job.tcp)
            handle_tcp(job.fd, &job.peer, job.peerlen);
        else
            handle_udp(&job);
    }
    return NULL;
}

static void *poll_config(void *arg)
{
    int seconds = *(int *)arg;
    if (seconds < 1)
        seconds = 1;
    while (!g_stop) {
        for (int i = 0; i < seconds && !g_stop; i++)
            sleep(1);
        if (g_stop)
            break;
        int status = 0;
        int rc = ity_fetch_install(&status);
        if (rc == -2) {
            ity_log(LOG_ERR, "head end rejected this proxy; not serving until it accepts us");
            ity_config_install(NULL);
            ity_knot_apply(NULL);
        }
    }
    return NULL;
}

static int listen_on(const char *node, int port, int tcp)
{
    char portbuf[8];
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    snprintf(portbuf, sizeof portbuf, "%d", port);
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = tcp ? SOCK_STREAM : SOCK_DGRAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICHOST;
    if (getaddrinfo(node, portbuf, &hints, &res) != 0 || !res)
        return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    int one = 1;
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (res->ai_family == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    if (bind(fd, res->ai_addr, res->ai_addrlen) < 0 || (tcp && listen(fd, 128) < 0)) {
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    freeaddrinfo(res);
    return fd;
}

static int g_fds[4];
static int g_tcp[4];
static int g_nfds;

int ity_listen(void)
{
    const char *listen_addr = getenv("ITY_LISTEN_ADDR");
    const char *port_env = getenv("ITY_LISTEN_PORT");
    int port = 53;
    if (port_env && port_env[0]) {
        char *end = NULL;
        long value = strtol(port_env, &end, 10);
        if (!end || *end || value < 1 || value > 65535) {
            ity_log(LOG_ERR, "ITY_LISTEN_PORT is not a port");
            return 1;
        }
        port = (int)value;
    }
    const char *nodes[2];
    int nnodes = 0;
    if (listen_addr && listen_addr[0]) {
        nodes[nnodes++] = listen_addr;
    } else {
        nodes[nnodes++] = "0.0.0.0";
        nodes[nnodes++] = "::";
    }
    g_nfds = 0;
    for (int i = 0; i < nnodes; i++) {
        int udp = listen_on(nodes[i], port, 0);
        int tcp = listen_on(nodes[i], port, 1);
        if (udp >= 0) {
            g_tcp[g_nfds] = 0;
            g_fds[g_nfds++] = udp;
        }
        if (tcp >= 0) {
            g_tcp[g_nfds] = 1;
            g_fds[g_nfds++] = tcp;
        }
        if (udp < 0 && tcp < 0)
            ity_log(LOG_WARNING, "not listening on %s port %d", nodes[i], port);
    }
    if (g_nfds == 0) {
        ity_log(LOG_ERR, "no DNS sockets opened");
        return 1;
    }
    return 0;
}

int ity_serve(int poll_seconds)
{
    pthread_t workers[ITY_WORKERS];
    pthread_t poller;
    if (g_nfds == 0) {
        ity_log(LOG_ERR, "DNS sockets are not open");
        return 1;
    }
    for (int i = 0; i < ITY_WORKERS; i++)
        pthread_create(&workers[i], NULL, worker, NULL);
    pthread_create(&poller, NULL, poll_config, &poll_seconds);
    /* The first pass finishes before any query is read, so the smoothed
     * times and SOA serials exist when answering starts.
     */
    if (ity_upstream_start() != 0)
        ity_log(LOG_ERR, "upstream health checks are not running");

    while (!g_stop) {
        struct pollfd pfds[5];
        int np = 0;
        for (int i = 0; i < g_nfds; i++) {
            pfds[np].fd = g_fds[i];
            pfds[np].events = POLLIN;
            np++;
        }
        if (g_wake[0] >= 0) {
            pfds[np].fd = g_wake[0];
            pfds[np].events = POLLIN;
            np++;
        }
        int rc = poll(pfds, (nfds_t)np, 500);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (g_stop)
            break;
        for (int i = 0; i < g_nfds; i++) {
            if ((pfds[i].revents & POLLIN) == 0)
                continue;
            if (g_tcp[i]) {
                struct sockaddr_storage peer;
                socklen_t peerlen = sizeof peer;
                int fd = accept(g_fds[i], (struct sockaddr *)&peer, &peerlen);
                struct job job;
                if (fd < 0)
                    continue;
                memset(&job, 0, sizeof job);
                job.tcp = 1;
                job.fd = fd;
                job.peer = peer;
                job.peerlen = peerlen;
                if (enqueue(job) != 0)
                    close(fd);
            } else {
                uint8_t buf[65535];
                struct sockaddr_storage peer;
                socklen_t peerlen = sizeof peer;
                ssize_t n = recvfrom(g_fds[i], buf, sizeof buf, 0, (struct sockaddr *)&peer, &peerlen);
                struct job job;
                if (n < 12)
                    continue;
                memset(&job, 0, sizeof job);
                job.fd = g_fds[i];
                job.data = malloc((size_t)n);
                if (!job.data)
                    continue;
                memcpy(job.data, buf, (size_t)n);
                job.len = (size_t)n;
                job.peer = peer;
                job.peerlen = peerlen;
                if (enqueue(job) != 0)
                    free(job.data);
            }
        }
    }
    pthread_mutex_lock(&g_qmu);
    pthread_cond_broadcast(&g_qcv);
    pthread_mutex_unlock(&g_qmu);
    ity_upstream_join();
    for (int i = 0; i < ITY_WORKERS; i++)
        pthread_join(workers[i], NULL);
    pthread_join(poller, NULL);
    for (int i = 0; i < g_nfds; i++)
        close(g_fds[i]);
    g_nfds = 0;
    return 0;
}
