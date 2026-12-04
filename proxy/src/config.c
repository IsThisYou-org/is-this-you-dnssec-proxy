#include "ity.h"

#include "json.h"

#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>

struct ity_http_result {
    int status;
    char *etag;
    char *last_modified;
    char *body;
    size_t body_length;
};

int ity_http_get(const char *url, const char *token, const char *ca_file, const char *etag, const char *ims,
                 struct ity_http_result *out);

static ity_config *g_cfg;
static pthread_mutex_t g_cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static char *g_url;
static char *g_token;
static char *g_ca;
static char *g_etag;
static char *g_ims;

static void config_free(ity_config *cfg)
{
    if (!cfg)
        return;
    for (int i = 0; i < cfg->nzones; i++) {
        ity_zone *zone = &cfg->zones[i];
        free(zone->name);
        ldns_rdf_deep_free(zone->apex);
        free(zone->upstream);
        for (int k = 0; k < zone->nkeys; k++) {
            if (zone->keys[k].key)
                ldns_key_deep_free(zone->keys[k].key);
        }
        free(zone->keys);
        ldns_rr_list_deep_free(zone->dnskeys);
    }
    free(cfg->zones);
    free(cfg);
}

ity_config *ity_config_acquire(void)
{
    pthread_mutex_lock(&g_cfg_mu);
    ity_config *cfg = g_cfg;
    if (cfg)
        atomic_fetch_add(&cfg->refs, 1);
    pthread_mutex_unlock(&g_cfg_mu);
    return cfg;
}

void ity_config_release(ity_config *cfg)
{
    if (!cfg)
        return;
    if (atomic_fetch_sub(&cfg->refs, 1) == 1)
        config_free(cfg);
}

void ity_config_install(ity_config *cfg)
{
    if (cfg)
        atomic_init(&cfg->refs, 1);
    pthread_mutex_lock(&g_cfg_mu);
    ity_config *old = g_cfg;
    g_cfg = cfg;
    pthread_mutex_unlock(&g_cfg_mu);
    if (old)
        ity_config_release(old);
}

int ity_http_configure(const char *url, const char *token, const char *ca_file)
{
    char *url_copy = strdup(url);
    char *token_copy = strdup(token);
    char *ca_copy = (ca_file && ca_file[0]) ? strdup(ca_file) : NULL;
    if (!url_copy || !token_copy || (ca_file && ca_file[0] && !ca_copy)) {
        free(url_copy);
        if (token_copy)
            explicit_bzero(token_copy, strlen(token_copy));
        free(token_copy);
        free(ca_copy);
        return -1;
    }
    free(g_url);
    if (g_token)
        explicit_bzero(g_token, strlen(g_token));
    free(g_token);
    free(g_ca);
    g_url = url_copy;
    g_token = token_copy;
    g_ca = ca_copy;
    return 0;
}

static void replace_cache_validators(char *etag, char *ims)
{
    free(g_etag);
    free(g_ims);
    g_etag = etag;
    g_ims = ims;
}

static const ity_json *need(const ity_json *obj, const char *key, ity_jtype type, char *err, size_t errlen)
{
    const ity_json *value = ity_json_object_get(obj, key);
    if (!value || value->type != type) {
        snprintf(err, errlen, "config field %s is missing", key);
        return NULL;
    }
    return value;
}

static int load_config(const char *text, size_t length, ity_config **out, char *err, size_t errlen)
{
    ity_json *root = ity_json_parse(text, length, err, errlen);
    ity_config *cfg = NULL;
    if (!root)
        return -1;
    if (root->type != ITY_JSON_OBJ) {
        snprintf(err, errlen, "config must be an object");
        goto fail;
    }
    const ity_json *generation = need(root, "generation", ITY_JSON_INT, err, errlen);
    const ity_json *zones = need(root, "zones", ITY_JSON_ARR, err, errlen);
    if (!generation || !zones)
        goto fail;
    size_t nzones = ity_json_length(zones);
    if (nzones > 64) {
        snprintf(err, errlen, "too many zones");
        goto fail;
    }
    cfg = calloc(1, sizeof *cfg);
    if (!cfg) {
        snprintf(err, errlen, "out of memory");
        goto fail;
    }
    cfg->generation = (long)generation->integer;
    cfg->nzones = (int)nzones;
    if (nzones) {
        cfg->zones = calloc(nzones, sizeof *cfg->zones);
        if (!cfg->zones) {
            snprintf(err, errlen, "out of memory");
            goto fail;
        }
    }
    for (size_t zi = 0; zi < nzones; zi++) {
        const ity_json *zone = ity_json_at(zones, zi);
        ity_zone *dst = &cfg->zones[zi];
        const ity_json *name;
        const ity_json *validity;
        const ity_json *ttl;
        const ity_json *upstreams;
        const ity_json *keys;
        if (!zone || zone->type != ITY_JSON_OBJ) {
            snprintf(err, errlen, "zone entry is not an object");
            goto fail;
        }
        name = need(zone, "name", ITY_JSON_STR, err, errlen);
        validity = need(zone, "rrsig_validity", ITY_JSON_INT, err, errlen);
        ttl = need(zone, "ttl_cap", ITY_JSON_INT, err, errlen);
        upstreams = need(zone, "upstreams", ITY_JSON_ARR, err, errlen);
        keys = need(zone, "keys", ITY_JSON_ARR, err, errlen);
        if (!name || !validity || !ttl || !upstreams || !keys)
            goto fail;
        if (validity->integer < 1 || ttl->integer < 1 || validity->integer > UINT32_MAX || ttl->integer > UINT32_MAX) {
            snprintf(err, errlen, "zone %s has a bad lifetime", name->string);
            goto fail;
        }
        dst->name = strdup(name->string);
        dst->rrsig_validity = (uint32_t)validity->integer;
        dst->ttl_cap = (uint32_t)ttl->integer;
        if (!dst->name || ldns_str2rdf_dname(&dst->apex, dst->name) != LDNS_STATUS_OK) {
            snprintf(err, errlen, "bad zone name");
            goto fail;
        }
        ldns_dname2canonical(dst->apex);
        size_t nup = ity_json_length(upstreams);
        size_t nkeys = ity_json_length(keys);
        if (nup < 1 || nup > 8 || nkeys < 1 || nkeys > 8) {
            snprintf(err, errlen, "zone %s has a bad upstream or key count", dst->name);
            goto fail;
        }
        dst->upstream = calloc(nup, sizeof *dst->upstream);
        dst->keys = calloc(nkeys, sizeof *dst->keys);
        dst->nupstreams = (int)nup;
        dst->nkeys = (int)nkeys;
        if (!dst->upstream || !dst->keys) {
            snprintf(err, errlen, "out of memory");
            goto fail;
        }
        for (size_t ui = 0; ui < nup; ui++) {
            const ity_json *up = ity_json_at(upstreams, ui);
            const ity_json *address = up ? need(up, "address", ITY_JSON_STR, err, errlen) : NULL;
            const ity_json *uport = up ? need(up, "port", ITY_JSON_INT, err, errlen) : NULL;
            struct addrinfo hints;
            struct addrinfo *res = NULL;
            char portbuf[8];
            if (!address || !uport || uport->integer < 1 || uport->integer > 65535) {
                snprintf(err, errlen, "bad upstream for %s", dst->name);
                goto fail;
            }
            memset(&hints, 0, sizeof hints);
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_DGRAM;
            hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
            snprintf(portbuf, sizeof portbuf, "%lld", uport->integer);
            if (getaddrinfo(address->string, portbuf, &hints, &res) != 0 || !res) {
                snprintf(err, errlen, "upstream %s is not a numeric address", address->string);
                goto fail;
            }
            memcpy(&dst->upstream[ui].addr, res->ai_addr, res->ai_addrlen);
            dst->upstream[ui].length = res->ai_addrlen;
            freeaddrinfo(res);
        }
        dst->dnskeys = ldns_rr_list_new();
        int active_ksk = 0;
        int active_zsk = 0;
        for (size_t ki = 0; ki < nkeys; ki++) {
            const ity_json *key = ity_json_at(keys, ki);
            const ity_json *role = key ? need(key, "role", ITY_JSON_STR, err, errlen) : NULL;
            const ity_json *active = key ? need(key, "active", ITY_JSON_BOOL, err, errlen) : NULL;
            const ity_json *flags = key ? need(key, "flags", ITY_JSON_INT, err, errlen) : NULL;
            const ity_json *algorithm = key ? need(key, "algorithm", ITY_JSON_INT, err, errlen) : NULL;
            const ity_json *priv = key ? need(key, "private", ITY_JSON_STR, err, errlen) : NULL;
            const ity_json *pub = key ? need(key, "public", ITY_JSON_STR, err, errlen) : NULL;
            const ity_json *activated = key ? ity_json_object_get(key, "activated") : NULL;
            uint8_t *priv_raw = NULL;
            uint8_t *pub_raw = NULL;
            size_t priv_len = 0;
            size_t pub_len = 0;
            if (!role || !active || !flags || !algorithm || !priv || !pub)
                goto fail;
            if (algorithm->integer != ity_dnssec.number) {
                snprintf(err, errlen, "zone %s key is not algorithm %u", dst->name, ity_dnssec.number);
                goto fail;
            }
            int ksk = strcmp(role->string, "ksk") == 0;
            if (!ksk && strcmp(role->string, "zsk") != 0) {
                snprintf(err, errlen, "zone %s has a bad key role", dst->name);
                goto fail;
            }
            if (ity_b64_decode(priv->string, &priv_raw, &priv_len) != 0 || priv_len != ity_dnssec.scalar_octets ||
                ity_b64_decode(pub->string, &pub_raw, &pub_len) != 0 || pub_len != ity_dnssec.scalar_octets * 2) {
                free(priv_raw);
                free(pub_raw);
                snprintf(err, errlen, "zone %s key material is the wrong size", dst->name);
                goto fail;
            }
            dst->keys[ki].ksk = ksk;
            dst->keys[ki].active = active->boolean;
            dst->keys[ki].flags = (uint16_t)flags->integer;
            if (activated && activated->type == ITY_JSON_INT && activated->integer > 0)
                dst->keys[ki].activated = (uint32_t)activated->integer;
            dst->keys[ki].key =
                ity_key_from_raw(priv_raw, priv_len, pub_raw, pub_len, dst->keys[ki].flags, dst->apex);
            explicit_bzero(priv_raw, priv_len);
            free(priv_raw);
            free(pub_raw);
            if (!dst->keys[ki].key) {
                snprintf(err, errlen, "zone %s key does not match its public key", dst->name);
                goto fail;
            }
            dst->keys[ki].tag = ldns_key_keytag(dst->keys[ki].key);
            ldns_rr *dnskey = ldns_key2rr(dst->keys[ki].key);
            if (!dnskey) {
                snprintf(err, errlen, "zone %s DNSKEY could not be built", dst->name);
                goto fail;
            }
            ldns_rr_set_class(dnskey, LDNS_RR_CLASS_IN);
            ldns_rr_set_ttl(dnskey, dst->ttl_cap);
            ldns_rr_list_push_rr(dst->dnskeys, dnskey);
            if (dst->keys[ki].active && ksk)
                active_ksk++;
            if (dst->keys[ki].active && !ksk)
                active_zsk++;
        }
        if (active_ksk < 1 || active_zsk < 1) {
            snprintf(err, errlen, "zone %s needs an active KSK and an active ZSK", dst->name);
            goto fail;
        }
    }
    ity_json_free(root);
    *out = cfg;
    return 0;

fail:
    ity_json_free(root);
    config_free(cfg);
    return -1;
}

int ity_fetch_install(int *http_status)
{
    struct ity_http_result result;
    ity_config *current = ity_config_acquire();
    const char *etag = current ? g_etag : NULL;
    const char *ims = current ? g_ims : NULL;
    if (current)
        ity_config_release(current);
    if (ity_http_get(g_url, g_token, g_ca, etag, ims, &result) != 0) {
        if (http_status)
            *http_status = 0;
        return -1;
    }
    if (http_status)
        *http_status = result.status;
    if (result.status == 304) {
        free(result.body);
        free(result.etag);
        free(result.last_modified);
        ity_config *held = ity_config_acquire();
        if (!held)
            return -1;
        ity_config_release(held);
        return 0;
    }
    if (result.status == 401 || result.status == 403) {
        replace_cache_validators(NULL, NULL);
        free(result.body);
        free(result.etag);
        free(result.last_modified);
        return -2;
    }
    if (result.status != 200 || !result.body) {
        free(result.body);
        free(result.etag);
        free(result.last_modified);
        return -1;
    }
    ity_config *cfg = NULL;
    char err[256];
    err[0] = '\0';
    if (load_config(result.body, result.body_length, &cfg, err, sizeof err) != 0) {
        ity_log(LOG_ERR, "config rejected: %s", err[0] ? err : "parse error");
        explicit_bzero(result.body, result.body_length);
        free(result.body);
        free(result.etag);
        free(result.last_modified);
        return -1;
    }
    explicit_bzero(result.body, result.body_length);
    free(result.body);
    replace_cache_validators(result.etag, result.last_modified);
    long generation = cfg->generation;
    int nzones = cfg->nzones;
    ity_config_install(cfg);
    ity_log(LOG_NOTICE, "loaded config generation %ld (%d zones)", generation, nzones);
    return 1;
}
