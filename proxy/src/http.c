#include "ity.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

struct ity_http_result {
    int status;
    char *etag;
    char *last_modified;
    char *body;
    size_t body_length;
};

/* Defined here and used by config.c. Kept out of the public header on purpose
 * so the DNS side of the program does not grow an HTTP type. */
int ity_http_get(const char *url, const char *token, const char *ca_file, const char *etag, const char *ims,
                 struct ity_http_result *out);

static int connect_timeout(int fd, const struct sockaddr *addr, socklen_t len, int timeout_ms)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;
    int rc = connect(fd, addr, len);
    if (rc < 0 && errno != EINPROGRESS) {
        fcntl(fd, F_SETFL, flags);
        return -1;
    }
    if (rc < 0) {
        struct pollfd pfd = {.fd = fd, .events = POLLOUT};
        do {
            rc = poll(&pfd, 1, timeout_ms);
        } while (rc < 0 && errno == EINTR);
        if (rc <= 0) {
            fcntl(fd, F_SETFL, flags);
            return -1;
        }
        int err = 0;
        socklen_t errlen = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0 || err != 0) {
            fcntl(fd, F_SETFL, flags);
            return -1;
        }
    }
    return fcntl(fd, F_SETFL, flags);
}

static int dial(const char *host, int port)
{
    struct sockaddr_in in4;
    struct sockaddr_in6 in6;
    memset(&in4, 0, sizeof in4);
    memset(&in6, 0, sizeof in6);
    if (inet_pton(AF_INET, host, &in4.sin_addr) == 1) {
        in4.sin_family = AF_INET;
        in4.sin_port = htons((uint16_t)port);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0 || connect_timeout(fd, (struct sockaddr *)&in4, sizeof in4, ITY_HTTP_TIMEOUT_MS) < 0) {
            if (fd >= 0)
                close(fd);
            return -1;
        }
        return fd;
    }
    if (inet_pton(AF_INET6, host, &in6.sin6_addr) == 1) {
        in6.sin6_family = AF_INET6;
        in6.sin6_port = htons((uint16_t)port);
        int fd = socket(AF_INET6, SOCK_STREAM, 0);
        if (fd < 0 || connect_timeout(fd, (struct sockaddr *)&in6, sizeof in6, ITY_HTTP_TIMEOUT_MS) < 0) {
            if (fd >= 0)
                close(fd);
            return -1;
        }
        return fd;
    }
    char portbuf[8];
    snprintf(portbuf, sizeof portbuf, "%d", port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, portbuf, &hints, &res) != 0)
        return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        if (connect_timeout(fd, ai->ai_addr, ai->ai_addrlen, ITY_HTTP_TIMEOUT_MS) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int parse_url(const char *url, char **host_out, int *port_out, char **path_out)
{
    if (strncmp(url, "https://", 8) != 0)
        return -1;
    const char *p = url + 8;
    const char *begin = p;
    const char *end;
    if (*p == '[') {
        begin = ++p;
        end = strchr(p, ']');
        if (!end || begin == end)
            return -1;
        p = end + 1;
    } else {
        end = p;
        while (*end && *end != ':' && *end != '/')
            end++;
        if (begin == end)
            return -1;
        p = end;
    }
    int port = 443;
    if (*p == ':') {
        char *next = NULL;
        long value = strtol(p + 1, &next, 10);
        if (next == p + 1 || value < 1 || value > 65535)
            return -1;
        port = (int)value;
        p = next;
    }
    const char *path = (*p == '\0') ? "/" : p;
    if (*path != '/')
        return -1;
    size_t hostlen = (size_t)(end - begin);
    char *host = malloc(hostlen + 1);
    char *path_copy = strdup(path);
    if (!host || !path_copy) {
        free(host);
        free(path_copy);
        return -1;
    }
    memcpy(host, begin, hostlen);
    host[hostlen] = '\0';
    *host_out = host;
    *path_out = path_copy;
    *port_out = port;
    return 0;
}

static int header_value(const char *headers, const char *name, char **out)
{
    size_t namelen = strlen(name);
    const char *p = headers;
    while (*p) {
        const char *line = p;
        const char *nl = strstr(p, "\r\n");
        size_t linelen = nl ? (size_t)(nl - p) : strlen(p);
        if (linelen > namelen + 1 && strncasecmp(line, name, namelen) == 0 && line[namelen] == ':') {
            const char *value = line + namelen + 1;
            while (*value == ' ' || *value == '\t')
                value++;
            size_t vlen = linelen - (size_t)(value - line);
            char *copy = malloc(vlen + 1);
            if (!copy)
                return -1;
            memcpy(copy, value, vlen);
            copy[vlen] = '\0';
            *out = copy;
            return 0;
        }
        if (!nl)
            break;
        p = nl + 2;
    }
    return -1;
}

static int decode_chunks(const char *src, size_t len, char **out, size_t *outlen, int *complete)
{
    size_t cap = 1024;
    char *body = malloc(cap);
    size_t n = 0;
    size_t i = 0;
    if (!body)
        return -1;
    *complete = 0;
    while (i < len) {
        char *end = NULL;
        if (i + 1 >= len)
            break;
        unsigned long size = strtoul(src + i, &end, 16);
        if (end == src + i) {
            free(body);
            return -1;
        }
        const char *line_end = memchr(end, '\n', (size_t)((src + len) - end));
        if (!line_end)
            break;
        i = (size_t)(line_end - src) + 1;
        if (size == 0) {
            *complete = 1;
            break;
        }
        if (i + size + 2 > len)
            break;
        if (n + size + 1 > cap) {
            while (n + size + 1 > cap)
                cap *= 2;
            char *grown = realloc(body, cap);
            if (!grown) {
                free(body);
                return -1;
            }
            body = grown;
        }
        memcpy(body + n, src + i, size);
        n += size;
        i += size;
        if (i + 1 >= len || src[i] != '\r' || src[i + 1] != '\n') {
            free(body);
            return -1;
        }
        i += 2;
    }
    body[n] = '\0';
    *out = body;
    *outlen = n;
    return 0;
}

int ity_http_get(const char *url, const char *token, const char *ca_file, const char *etag, const char *ims,
                 struct ity_http_result *out)
{
    char *host = NULL;
    char *path = NULL;
    int port = 443;
    int fd = -1;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    char *request = NULL;
    char *raw = NULL;
    size_t rawlen = 0;
    size_t rawcap = 0;
    memset(out, 0, sizeof *out);
    if (parse_url(url, &host, &port, &path) != 0 || !token)
        goto fail;
    fd = dial(host, port);
    if (fd < 0)
        goto fail;
    struct timeval tv = {.tv_sec = ITY_HTTP_TIMEOUT_MS / 1000, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        goto fail;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (ca_file && ca_file[0]) {
        if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1)
            goto fail;
    } else if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        goto fail;
    }
    ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, fd) != 1)
        goto fail;
    int numeric = 0;
    unsigned char dummy[16];
    if (inet_pton(AF_INET, host, dummy) == 1 || inet_pton(AF_INET6, host, dummy) == 1) {
        numeric = 1;
        X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
        if (X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1)
            goto fail;
    } else {
        if (SSL_set_tlsext_host_name(ssl, host) != 1 || SSL_set1_host(ssl, host) != 1)
            goto fail;
    }
    (void)numeric;
    if (SSL_connect(ssl) != 1)
        goto fail;

    int v6 = strchr(host, ':') != NULL;
    char hosthdr[512];
    if (v6)
        snprintf(hosthdr, sizeof hosthdr, port == 443 ? "[%s]" : "[%s]:%d", host, port);
    else
        snprintf(hosthdr, sizeof hosthdr, port == 443 ? "%s" : "%s:%d", host, port);
    size_t reqcap = strlen(path) + strlen(token) + strlen(hosthdr) + (etag ? strlen(etag) : 0) + (ims ? strlen(ims) : 0) +
                    256;
    request = malloc(reqcap);
    if (!request)
        goto fail;
    int wrote = snprintf(request, reqcap,
                         "GET %s HTTP/1.1\r\n"
                         "Host: %s\r\n"
                         "User-Agent: ity-proxy\r\n"
                         "Accept: application/json\r\n"
                         "X-ITY-Token: %s\r\n"
                         "Connection: close\r\n"
                         "%s%s%s"
                         "%s%s%s"
                         "\r\n",
                         path, hosthdr, token, etag ? "If-None-Match: " : "", etag ? etag : "", etag ? "\r\n" : "",
                         ims ? "If-Modified-Since: " : "", ims ? ims : "", ims ? "\r\n" : "");
    if (wrote < 0 || (size_t)wrote >= reqcap)
        goto fail;
    size_t off = 0;
    while (off < (size_t)wrote) {
        int n = SSL_write(ssl, request + off, (int)((size_t)wrote - off));
        if (n <= 0)
            goto fail;
        off += (size_t)n;
    }
    explicit_bzero(request, reqcap);
    free(request);
    request = NULL;

    for (;;) {
        char tmp[4096];
        int n = SSL_read(ssl, tmp, sizeof tmp);
        if (n == 0)
            break;
        if (n < 0)
            goto fail;
        if (rawlen + (size_t)n + 1 > 1024 * 1024 + 65536)
            goto fail;
        if (rawlen + (size_t)n + 1 > rawcap) {
            size_t cap = rawcap ? rawcap * 2 : 8192;
            while (cap < rawlen + (size_t)n + 1)
                cap *= 2;
            char *grown = realloc(raw, cap);
            if (!grown)
                goto fail;
            raw = grown;
            rawcap = cap;
        }
        memcpy(raw + rawlen, tmp, (size_t)n);
        rawlen += (size_t)n;
        raw[rawlen] = '\0';
        if (strstr(raw, "\r\n\r\n") && strstr(raw, "Content-Length:") == NULL && strstr(raw, "content-length:") == NULL)
            continue;
        char *split = strstr(raw, "\r\n\r\n");
        if (!split)
            continue;
        char *cl = NULL;
        size_t header_bytes = (size_t)(split - raw);
        char saved = raw[header_bytes];
        raw[header_bytes] = '\0';
        int have_len = header_value(raw, "Content-Length", &cl) == 0;
        raw[header_bytes] = saved;
        if (have_len) {
            long need = strtol(cl, NULL, 10);
            free(cl);
            size_t have = rawlen - (header_bytes + 4);
            if (need >= 0 && have >= (size_t)need)
                break;
        }
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    ssl = NULL;
    close(fd);
    fd = -1;
    SSL_CTX_free(ctx);
    ctx = NULL;

    if (!raw)
        goto fail;
    char *split = strstr(raw, "\r\n\r\n");
    if (!split || strncmp(raw, "HTTP/1.", 7) != 0)
        goto fail;
    out->status = atoi(raw + 9);
    *split = '\0';
    char *etag_hdr = NULL;
    char *lm_hdr = NULL;
    char *cl_hdr = NULL;
    char *te_hdr = NULL;
    header_value(raw, "ETag", &etag_hdr);
    header_value(raw, "Last-Modified", &lm_hdr);
    header_value(raw, "Content-Length", &cl_hdr);
    header_value(raw, "Transfer-Encoding", &te_hdr);
    const char *body = split + 4;
    size_t bodylen = rawlen - (size_t)(body - raw);
    if (te_hdr && strcasestr(te_hdr, "chunked")) {
        char *decoded = NULL;
        size_t decoded_len = 0;
        int complete = 0;
        if (decode_chunks(body, bodylen, &decoded, &decoded_len, &complete) != 0 || !complete) {
            free(decoded);
            free(etag_hdr);
            free(lm_hdr);
            free(cl_hdr);
            free(te_hdr);
            goto fail;
        }
        out->body = decoded;
        out->body_length = decoded_len;
    } else {
        if (cl_hdr) {
            long need = strtol(cl_hdr, NULL, 10);
            if (need < 0 || (size_t)need > bodylen) {
                free(etag_hdr);
                free(lm_hdr);
                free(cl_hdr);
                free(te_hdr);
                goto fail;
            }
            bodylen = (size_t)need;
        }
        char *copy = malloc(bodylen + 1);
        if (!copy) {
            free(etag_hdr);
            free(lm_hdr);
            free(cl_hdr);
            free(te_hdr);
            goto fail;
        }
        memcpy(copy, body, bodylen);
        copy[bodylen] = '\0';
        out->body = copy;
        out->body_length = bodylen;
    }
    out->etag = etag_hdr;
    out->last_modified = lm_hdr;
    free(cl_hdr);
    free(te_hdr);
    free(raw);
    free(host);
    free(path);
    return 0;

fail:
    if (ssl) {
        SSL_free(ssl);
    }
    if (ctx)
        SSL_CTX_free(ctx);
    if (fd >= 0)
        close(fd);
    if (request) {
        explicit_bzero(request, strlen(request));
        free(request);
    }
    free(raw);
    free(host);
    free(path);
    free(out->body);
    free(out->etag);
    free(out->last_modified);
    memset(out, 0, sizeof *out);
    return -1;
}
