#include "ity.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

static int zone_has_local_copy(const ity_config *cfg)
{
    if (!cfg)
        return 0;
    for (int i = 0; i < cfg->nzones; i++) {
        if (cfg->zones[i].local_copy)
            return 1;
    }
    return 0;
}

static int yaml_quote(FILE *out, const char *text)
{
    if (fputc('"', out) == EOF)
        return -1;
    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (*p == '"' || *p == '\\') {
            if (fputc('\\', out) == EOF)
                return -1;
        }
        if (*p < 0x20)
            return -1;
        if (fputc(*p, out) == EOF)
            return -1;
    }
    return fputc('"', out) == EOF ? -1 : 0;
}

static void remote_id(const char *zone, char *out, size_t outlen)
{
    size_t n = 0;
    out[n++] = 'z';
    for (const unsigned char *p = (const unsigned char *)zone; *p && n + 1 < outlen; p++) {
        unsigned char c = *p;
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            out[n++] = (char)c;
        else
            out[n++] = '-';
    }
    out[n] = '\0';
}

static int write_address(FILE *out, const ity_upstream *up)
{
    char host[NI_MAXHOST];
    char serv[NI_MAXSERV];
    if (getnameinfo((const struct sockaddr *)&up->addr, up->length, host, sizeof host, serv, sizeof serv,
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0)
        return -1;
    if (up->addr.ss_family == AF_INET6)
        return fprintf(out, "%s@%s", host, serv) < 0 ? -1 : 0;
    return fprintf(out, "%s@%s", host, serv) < 0 ? -1 : 0;
}

static int key_already_written(const ity_config *cfg, int upto, const char *name)
{
    for (int i = 0; i < upto; i++) {
        if (cfg->zones[i].local_copy && cfg->zones[i].tsig.name && strcmp(cfg->zones[i].tsig.name, name) == 0)
            return 1;
    }
    return 0;
}

static int write_header(FILE *out)
{
    return fprintf(out,
                   "server:\n"
                   "    listen: 127.0.0.1@5353\n"
                   "    rundir: \"%s\"\n"
                   "    pidfile: \"%s/knot.pid\"\n"
                   "    automatic-acl: off\n"
                   "    identity: \"\"\n"
                   "    version: \"\"\n"
                   "    nsid: \"\"\n"
                   "\n"
                   "control:\n"
                   "    listen: \"%s/knot.sock\"\n"
                   "\n"
                   "log:\n"
                   "  - target: syslog\n"
                   "    any: info\n"
                   "\n"
                   "database:\n"
                   "    storage: \"%s\"\n"
                   "\n"
                   "template:\n"
                   "  - id: default\n"
                   "    storage: \"%s\"\n"
                   "    journal-content: all\n"
                   "    zonefile-sync: -1\n"
                   "    zonefile-load: none\n"
                   "    dnssec-signing: off\n"
                   "\n",
                   ITY_KNOT_DIR, ITY_KNOT_DIR, ITY_KNOT_DIR, ITY_KNOT_STORE, ITY_KNOT_STORE) < 0
               ? -1
               : 0;
}

static int write_keys(FILE *out, const ity_config *cfg)
{
    int any = 0;
    if (!cfg)
        return 0;
    for (int i = 0; i < cfg->nzones; i++) {
        const ity_zone *zone = &cfg->zones[i];
        if (!zone->local_copy || !zone->tsig.name)
            continue;
        if (key_already_written(cfg, i, zone->tsig.name))
            continue;
        if (!any) {
            if (fprintf(out, "key:\n") < 0)
                return -1;
            any = 1;
        }
        if (fprintf(out, "  - id: ") < 0 || yaml_quote(out, zone->tsig.name) != 0)
            return -1;
        if (fprintf(out, "\n    algorithm: %s\n    secret: ", zone->tsig.algorithm) < 0)
            return -1;
        if (yaml_quote(out, zone->tsig.secret) != 0 || fputc('\n', out) == EOF)
            return -1;
    }
    if (any && fputc('\n', out) == EOF)
        return -1;
    return 0;
}

static int write_remotes(FILE *out, const ity_config *cfg)
{
    int any = 0;
    if (!cfg)
        return 0;
    for (int i = 0; i < cfg->nzones; i++) {
        const ity_zone *zone = &cfg->zones[i];
        char id[280];
        if (!zone->local_copy)
            continue;
        if (!any) {
            if (fprintf(out, "remote:\n") < 0)
                return -1;
            any = 1;
        }
        remote_id(zone->name, id, sizeof id);
        if (fprintf(out, "  - id: %s\n    address: [", id) < 0)
            return -1;
        for (int u = 0; u < zone->nnotify; u++) {
            if (u && fprintf(out, ", ") < 0)
                return -1;
            if (write_address(out, &zone->notify_from[u]) != 0)
                return -1;
        }
        if (fprintf(out, "]\n") < 0)
            return -1;
        if (zone->tsig.name) {
            if (fprintf(out, "    key: ") < 0 || yaml_quote(out, zone->tsig.name) != 0 || fputc('\n', out) == EOF)
                return -1;
        }
    }
    if (any && fputc('\n', out) == EOF)
        return -1;
    return 0;
}

static int write_acls(FILE *out, const ity_config *cfg)
{
    if (fprintf(out,
                "acl:\n"
                "  - id: notify-local\n"
                "    address: 127.0.0.1\n"
                "    action: notify\n"
                "  - id: deny-xfr-update\n"
                "    action: [transfer, update, notify]\n"
                "    deny: on\n") < 0)
        return -1;
    if (!cfg)
        return fputc('\n', out) == EOF ? -1 : 0;
    for (int i = 0; i < cfg->nzones; i++) {
        const ity_zone *zone = &cfg->zones[i];
        char id[280];
        if (!zone->local_copy || !zone->tsig.name)
            continue;
        remote_id(zone->name, id, sizeof id);
        if (fprintf(out, "  - id: notify-%s\n    address: 127.0.0.1\n    key: ", id) < 0)
            return -1;
        if (yaml_quote(out, zone->tsig.name) != 0)
            return -1;
        if (fprintf(out, "\n    action: notify\n") < 0)
            return -1;
    }
    return fputc('\n', out) == EOF ? -1 : 0;
}

static int write_zones(FILE *out, const ity_config *cfg)
{
    int any = 0;
    if (!cfg)
        return 0;
    for (int i = 0; i < cfg->nzones; i++) {
        const ity_zone *zone = &cfg->zones[i];
        char id[280];
        if (!zone->local_copy)
            continue;
        if (!any) {
            if (fprintf(out, "zone:\n") < 0)
                return -1;
            any = 1;
        }
        remote_id(zone->name, id, sizeof id);
        if (fprintf(out, "  - domain: ") < 0 || yaml_quote(out, zone->name) != 0)
            return -1;
        if (fprintf(out, "\n    master: %s\n", id) < 0)
            return -1;
        if (zone->tsig.name) {
            if (fprintf(out, "    acl: [notify-%s, deny-xfr-update]\n", id) < 0)
                return -1;
        } else if (fprintf(out, "    acl: [notify-local, deny-xfr-update]\n") < 0) {
            return -1;
        }
    }
    return 0;
}

int ity_knot_write(const ity_config *cfg, const char *path)
{
    char tmp[512];
    FILE *out;
    int fd;
    if (!path || !path[0])
        return -1;
    if (snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp)
        return -1;
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0640);
    if (fd < 0)
        return -1;
    out = fdopen(fd, "w");
    if (!out) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (write_header(out) != 0 || write_keys(out, cfg) != 0 || write_remotes(out, cfg) != 0 ||
        write_acls(out, cfg) != 0 || write_zones(out, cfg) != 0 || fflush(out) != 0 || fsync(fileno(out)) != 0) {
        fclose(out);
        unlink(tmp);
        return -1;
    }
    if (fclose(out) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int run_knotc(void)
{
    pid_t pid = fork();
    int status = 0;
    if (pid < 0)
        return -1;
    if (pid == 0) {
        execlp("knotc", "knotc", "-c", ITY_KNOT_CONF, "reload", (char *)NULL);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0)
        return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return -1;
    return 0;
}

static int g_knot_applied;

int ity_knot_apply(const ity_config *cfg)
{
    struct stat st;
    int tries;
    for (tries = 0; tries < 20; tries++) {
        if (stat(ITY_KNOT_DIR, &st) == 0 && S_ISDIR(st.st_mode))
            break;
        if (!zone_has_local_copy(cfg) && tries > 0)
            return 0;
        sleep(1);
    }
    if (stat(ITY_KNOT_DIR, &st) != 0 || !S_ISDIR(st.st_mode)) {
        if (zone_has_local_copy(cfg)) {
            ity_log(LOG_ERR, "local_copy is set but %s is missing", ITY_KNOT_DIR);
            g_knot_applied = 0;
            return -1;
        }
        return 0;
    }
    if (ity_knot_write(cfg, ITY_KNOT_CONF) != 0) {
        ity_log(LOG_ERR, "could not write %s: %s", ITY_KNOT_CONF, strerror(errno));
        g_knot_applied = 0;
        return -1;
    }
    for (tries = 0; tries < 20; tries++) {
        if (run_knotc() == 0) {
            ity_log(LOG_NOTICE, "knot reloaded");
            g_knot_applied = 1;
            return 0;
        }
        sleep(1);
    }
    ity_log(LOG_ERR, "knotc reload failed");
    g_knot_applied = 0;
    return -1;
}

int ity_knot_ready(void)
{
    return g_knot_applied;
}
