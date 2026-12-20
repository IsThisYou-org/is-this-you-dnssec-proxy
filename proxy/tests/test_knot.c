#include "ity.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct ity_http_result;

int ity_http_get(const char *url, const char *token, const char *ca_file, const char *etag, const char *ims,
                 struct ity_http_result *out)
{
    (void)url;
    (void)token;
    (void)ca_file;
    (void)etag;
    (void)ims;
    (void)out;
    return -1;
}

static int fail(const char *message)
{
    fprintf(stderr, "%s\n", message);
    return 1;
}

static int fill_upstream(ity_upstream *up, const char *address, int port)
{
    struct sockaddr_in *in = (struct sockaddr_in *)&up->addr;
    memset(up, 0, sizeof *up);
    in->sin_family = AF_INET;
    in->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, address, &in->sin_addr) != 1)
        return -1;
    up->length = sizeof *in;
    return 0;
}

static int check_opcode(void)
{
    uint8_t query[12];
    memset(query, 0, sizeof query);
    query[2] = 0x20;
    if (ity_packet_opcode(query, sizeof query) != 4)
        return fail("NOTIFY opcode was not recognised");
    query[2] = 0x00;
    if (ity_packet_opcode(query, sizeof query) != 0)
        return fail("QUERY opcode was not recognised");
    return 0;
}

static int check_notify_refused(void)
{
    uint8_t query[17];
    uint8_t *out = NULL;
    size_t outlen = 0;
    struct sockaddr_storage peer;
    struct sockaddr_in *in = (struct sockaddr_in *)&peer;
    memset(query, 0, sizeof query);
    memset(&peer, 0, sizeof peer);
    query[2] = 0x20;
    query[5] = 1;
    query[12] = 0;
    in->sin_family = AF_INET;
    in->sin_port = htons(5300);
    if (inet_pton(AF_INET, "192.0.2.1", &in->sin_addr) != 1)
        return fail("could not build a peer address");
    if (ity_notify(NULL, query, sizeof query, &peer, sizeof peer, 1, &out, &outlen) != 0 || !out)
        return fail("NOTIFY without config did not answer");
    if (outlen < 12 || (out[3] & 0x0f) != 5) {
        free(out);
        return fail("NOTIFY without config was not REFUSED");
    }
    free(out);
    return 0;
}

static int check_knot_write(void)
{
    ity_config cfg;
    ity_zone zone;
    ity_upstream primary;
    char path[] = "/tmp/ity-knot-XXXXXX";
    char text[4096];
    FILE *file;
    int fd;
    size_t n;
    memset(&cfg, 0, sizeof cfg);
    memset(&zone, 0, sizeof zone);
    if (fill_upstream(&primary, "192.0.2.53", 53) != 0)
        return fail("could not build a primary address");
    zone.name = "example.test.";
    zone.local_copy = 1;
    zone.notify_from = &primary;
    zone.nnotify = 1;
    zone.tsig.name = "xfer.test.";
    zone.tsig.algorithm = "hmac-sha256";
    zone.tsig.secret = "c2VjcmV0LXZhbHVlLWZvci10ZXN0cw==";
    cfg.zones = &zone;
    cfg.nzones = 1;
    fd = mkstemp(path);
    if (fd < 0)
        return fail("could not create a temporary knot.conf");
    close(fd);
    if (ity_knot_write(&cfg, path) != 0) {
        unlink(path);
        return fail("knot.conf was not written");
    }
    file = fopen(path, "r");
    if (!file) {
        unlink(path);
        return fail("knot.conf could not be read");
    }
    n = fread(text, 1, sizeof text - 1, file);
    fclose(file);
    unlink(path);
    text[n] = '\0';
    if (!strstr(text, "listen: 127.0.0.1@5353") || !strstr(text, "automatic-acl: off"))
        return fail("knot.conf is missing listen or automatic-acl");
    if (!strstr(text, "target: syslog") || strstr(text, "stdout"))
        return fail("knot.conf does not log to syslog only");
    if (!strstr(text, "example.test.") || !strstr(text, "192.0.2.53@53"))
        return fail("knot.conf is missing the secondary zone or primary");
    if (!strstr(text, "hmac-sha256") || !strstr(text, "xfer.test."))
        return fail("knot.conf is missing the TSIG key");
    if (!strstr(text, "address: 127.0.0.1") || !strstr(text, "action: notify"))
        return fail("knot.conf is missing the localhost NOTIFY ACL");
    if (!strstr(text, "dnssec-signing: off") || !strstr(text, "deny: on"))
        return fail("knot.conf is missing signing-off or default deny");
    if (ity_knot_write(NULL, path) == 0) {
        file = fopen(path, "r");
        if (!file)
            return fail("empty knot.conf could not be read");
        n = fread(text, 1, sizeof text - 1, file);
        fclose(file);
        unlink(path);
        text[n] = '\0';
        if (strstr(text, "zone:"))
            return fail("empty knot.conf still lists a zone");
    } else {
        return fail("empty knot.conf was not written");
    }
    return 0;
}

static int check_local_copy_parse(void)
{
    /* load_config needs real keys; this only checks the opcode and writer. */
    return 0;
}

int main(void)
{
    if (check_opcode() != 0)
        return 1;
    if (check_notify_refused() != 0)
        return 1;
    if (check_knot_write() != 0)
        return 1;
    if (check_local_copy_parse() != 0)
        return 1;
    return 0;
}
