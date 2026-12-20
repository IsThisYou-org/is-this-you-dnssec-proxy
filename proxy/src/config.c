#include "ity.h"

#include "json.h"

#include <ctype.h>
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
        free(zone->notify_from);
        free(zone->tsig.name);
        free(zone->tsig.algorithm);
        if (zone->tsig.secret) {
            explicit_bzero(zone->tsig.secret, strlen(zone->tsig.secret));
            free(zone->tsig.secret);
        }
        for (int k = 0; k < zone->nkeys; k++) {
            if (zone->keys[k].key)
                ldns_key_deep_free(zone->keys[k].key);
        }
        free(zone->keys);
        free(zone->apex_types);
        free(zone->below_types);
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

#define ITY_TYPE_LIST_MAX 32

typedef struct {
    ldns_rr_type *apex;
    size_t n_apex;
    int apex_set;
    ldns_rr_type *below;
    size_t n_below;
    int below_set;
    int max_set;
    uint32_t ttl_max;
    int min_set;
    uint32_t ttl_min;
} ity_defaults;

static void defaults_clear(ity_defaults *defaults)
{
    free(defaults->apex);
    free(defaults->below);
    defaults->apex = NULL;
    defaults->below = NULL;
}

static int optional_u32(const ity_json *obj, const char *key, int *set, uint32_t *out, char *err, size_t errlen)
{
    const ity_json *value = ity_json_object_get(obj, key);
    if (!value)
        return 0;
    if (value->type != ITY_JSON_INT || value->integer < 0 || value->integer > UINT32_MAX) {
        snprintf(err, errlen, "config field %s is not a ttl", key);
        return -1;
    }
    *set = 1;
    *out = (uint32_t)value->integer;
    return 0;
}

static int parse_one_type(const char *text, ldns_rr_type *out)
{
    char buf[64];
    size_t length = strlen(text);
    if (length == 0 || length >= sizeof buf)
        return -1;
    for (size_t i = 0; i < length; i++)
        buf[i] = (char)toupper((unsigned char)text[i]);
    buf[length] = '\0';
    ldns_rr_type type = ldns_get_rr_type_by_name(buf);
    if (type == 0)
        return -1;
    if (!ity_ordinary_type(type))
        return -1;
    *out = type;
    return 0;
}

static int parse_type_list(const ity_json *arr, ldns_rr_type **out, size_t *count, char *err, size_t errlen,
                           const char *what)
{
    size_t n = ity_json_length(arr);
    ldns_rr_type *types;
    if (n > ITY_TYPE_LIST_MAX) {
        snprintf(err, errlen, "%s lists too many types", what);
        return -1;
    }
    types = n ? calloc(n, sizeof *types) : NULL;
    if (n && !types) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        const ity_json *item = ity_json_at(arr, i);
        if (!item || item->type != ITY_JSON_STR || parse_one_type(item->string, &types[i]) != 0) {
            free(types);
            snprintf(err, errlen, "%s has a bad type name", what);
            return -1;
        }
        for (size_t earlier = 0; earlier < i; earlier++) {
            if (types[earlier] == types[i]) {
                free(types);
                snprintf(err, errlen, "%s repeats a type", what);
                return -1;
            }
        }
    }
    *out = types;
    *count = n;
    return 0;
}

static int optional_types(const ity_json *obj, const char *key, ldns_rr_type **out, size_t *count, int *set, char *err,
                          size_t errlen)
{
    const ity_json *value = ity_json_object_get(obj, key);
    if (!value)
        return 0;
    if (value->type != ITY_JSON_ARR) {
        snprintf(err, errlen, "config field %s is not a list", key);
        return -1;
    }
    if (parse_type_list(value, out, count, err, errlen, key) != 0)
        return -1;
    *set = 1;
    return 0;
}

static int copy_types(ldns_rr_type **dst, size_t *count, const ldns_rr_type *src, size_t nsrc)
{
    ldns_rr_type *copy = nsrc ? calloc(nsrc, sizeof *copy) : NULL;
    if (nsrc && !copy)
        return -1;
    if (nsrc)
        memcpy(copy, src, nsrc * sizeof *copy);
    *dst = copy;
    *count = nsrc;
    return 0;
}

static int load_defaults(const ity_json *root, ity_defaults *defaults, char *err, size_t errlen)
{
    const ity_json *obj = ity_json_object_get(root, "defaults");
    memset(defaults, 0, sizeof *defaults);
    if (!obj)
        return 0;
    if (obj->type != ITY_JSON_OBJ) {
        snprintf(err, errlen, "defaults is not an object");
        return -1;
    }
    if (optional_types(obj, "apex_types", &defaults->apex, &defaults->n_apex, &defaults->apex_set, err, errlen) != 0)
        return -1;
    if (optional_types(obj, "below_apex_types", &defaults->below, &defaults->n_below, &defaults->below_set, err,
                       errlen) != 0)
        return -1;
    if (optional_u32(obj, "ttl_max", &defaults->max_set, &defaults->ttl_max, err, errlen) != 0)
        return -1;
    if (optional_u32(obj, "ttl_min", &defaults->min_set, &defaults->ttl_min, err, errlen) != 0)
        return -1;
    if (defaults->max_set && defaults->min_set && defaults->ttl_min > defaults->ttl_max) {
        snprintf(err, errlen, "default ttl min is above ttl max");
        return -1;
    }
    return 0;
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

static int parse_local_copy(const ity_json *zone, ity_zone *dst, char *err, size_t errlen)
{
    const ity_json *value = ity_json_object_get(zone, "local_copy");
    if (!value)
        return 0;
    if (value->type != ITY_JSON_BOOL) {
        snprintf(err, errlen, "config field local_copy is not a boolean");
        return -1;
    }
    dst->local_copy = value->boolean ? 1 : 0;
    return 0;
}

static int tsig_algorithm_ok(const char *algorithm)
{
    return strcmp(algorithm, "hmac-sha256") == 0 || strcmp(algorithm, "hmac-sha384") == 0 ||
           strcmp(algorithm, "hmac-sha512") == 0;
}

static int parse_tsig(const ity_json *zone, ity_zone *dst, char *err, size_t errlen)
{
    const ity_json *obj = ity_json_object_get(zone, "tsig");
    const ity_json *name;
    const ity_json *algorithm;
    const ity_json *secret;
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    if (!obj)
        return 0;
    if (obj->type != ITY_JSON_OBJ) {
        snprintf(err, errlen, "config field tsig is not an object");
        return -1;
    }
    name = ity_json_object_get(obj, "name");
    algorithm = ity_json_object_get(obj, "algorithm");
    secret = ity_json_object_get(obj, "secret");
    if (!name || name->type != ITY_JSON_STR || !name->string[0]) {
        snprintf(err, errlen, "config field tsig.name is missing");
        return -1;
    }
    if (!algorithm || algorithm->type != ITY_JSON_STR || !tsig_algorithm_ok(algorithm->string)) {
        snprintf(err, errlen, "config field tsig.algorithm must be hmac-sha256, hmac-sha384, or hmac-sha512");
        return -1;
    }
    if (!secret || secret->type != ITY_JSON_STR || !secret->string[0]) {
        snprintf(err, errlen, "config field tsig.secret is missing");
        return -1;
    }
    if (strlen(name->string) > ITY_TSIG_NAME_MAX) {
        snprintf(err, errlen, "config field tsig.name is too long");
        return -1;
    }
    if (ity_b64_decode(secret->string, &raw, &raw_len) != 0 || raw_len < 1) {
        free(raw);
        snprintf(err, errlen, "config field tsig.secret is not valid base64");
        return -1;
    }
    free(raw);
    dst->tsig.name = strdup(name->string);
    dst->tsig.algorithm = strdup(algorithm->string);
    dst->tsig.secret = strdup(secret->string);
    if (!dst->tsig.name || !dst->tsig.algorithm || !dst->tsig.secret) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    return 0;
}

static int fill_local_knot(ity_upstream *up)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    if (getaddrinfo(ITY_KNOT_ADDR, "5353", &hints, &res) != 0 || !res)
        return -1;
    memcpy(&up->addr, res->ai_addr, res->ai_addrlen);
    up->length = res->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

int ity_load_config(const char *text, size_t length, ity_config **out, char *err, size_t errlen)
{
    ity_json *root = ity_json_parse(text, length, err, errlen);
    ity_config *cfg = NULL;
    ity_defaults defaults;
    memset(&defaults, 0, sizeof defaults);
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
    if (load_defaults(root, &defaults, err, errlen) != 0)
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
        if (parse_local_copy(zone, dst, err, errlen) != 0)
            goto fail;
        if (parse_tsig(zone, dst, err, errlen) != 0)
            goto fail;
        if (optional_types(zone, "apex_types", &dst->apex_types, &dst->n_apex_types, &dst->apex_types_set, err,
                           errlen) != 0)
            goto fail;
        if (optional_types(zone, "below_apex_types", &dst->below_types, &dst->n_below_types, &dst->below_types_set, err,
                           errlen) != 0)
            goto fail;
        if (!dst->apex_types_set && defaults.apex_set) {
            if (copy_types(&dst->apex_types, &dst->n_apex_types, defaults.apex, defaults.n_apex) != 0) {
                snprintf(err, errlen, "out of memory");
                goto fail;
            }
            dst->apex_types_set = 1;
        }
        if (!dst->below_types_set && defaults.below_set) {
            if (copy_types(&dst->below_types, &dst->n_below_types, defaults.below, defaults.n_below) != 0) {
                snprintf(err, errlen, "out of memory");
                goto fail;
            }
            dst->below_types_set = 1;
        }
        {
            int zone_max_set = 0;
            int zone_min_set = 0;
            uint32_t zone_max = 0;
            uint32_t zone_min = 0;
            if (optional_u32(zone, "ttl_max", &zone_max_set, &zone_max, err, errlen) != 0)
                goto fail;
            if (optional_u32(zone, "ttl_min", &zone_min_set, &zone_min, err, errlen) != 0)
                goto fail;
            dst->ttl_max = zone_max_set ? zone_max : (defaults.max_set ? defaults.ttl_max : dst->ttl_cap);
            dst->ttl_min = zone_min_set ? zone_min : (defaults.min_set ? defaults.ttl_min : 0);
        }
        if (dst->ttl_min > dst->ttl_max) {
            snprintf(err, errlen, "zone %s ttl min is above ttl max", dst->name);
            goto fail;
        }
        if ((unsigned long long)dst->ttl_max + ITY_INCEPTION_SKEW > dst->rrsig_validity) {
            snprintf(err, errlen, "zone %s ttl max outlives the RRSIG", dst->name);
            goto fail;
        }
        /* The head end sends the list this proxy queries for the zone. */
        size_t nup = ity_json_length(upstreams);
        size_t nkeys = ity_json_length(keys);
        if (nup < 1 || nup > ITY_UPSTREAM_MAX || nkeys < 1 || nkeys > 8) {
            snprintf(err, errlen, "zone %s has a bad upstream or key count", dst->name);
            goto fail;
        }
        dst->notify_from = calloc(nup, sizeof *dst->notify_from);
        dst->keys = calloc(nkeys, sizeof *dst->keys);
        dst->nnotify = (int)nup;
        dst->nkeys = (int)nkeys;
        if (!dst->notify_from || !dst->keys) {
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
            memcpy(&dst->notify_from[ui].addr, res->ai_addr, res->ai_addrlen);
            dst->notify_from[ui].length = res->ai_addrlen;
            freeaddrinfo(res);
        }
        if (dst->local_copy) {
            dst->upstream = calloc(1, sizeof *dst->upstream);
            dst->nupstreams = 1;
            if (!dst->upstream || fill_local_knot(&dst->upstream[0]) != 0) {
                snprintf(err, errlen, "zone %s local_copy could not use the local Knot address", dst->name);
                goto fail;
            }
        } else {
            dst->upstream = calloc(nup, sizeof *dst->upstream);
            dst->nupstreams = (int)nup;
            if (!dst->upstream) {
                snprintf(err, errlen, "out of memory");
                goto fail;
            }
            memcpy(dst->upstream, dst->notify_from, nup * sizeof *dst->upstream);
        }
        dst->dnskeys = ldns_rr_list_new();
        int active_ksk = 0;
        int active_zsk = 0;
        int zone_algorithm = 0;
        for (size_t ki = 0; ki < nkeys; ki++) {
            const ity_json *key = ity_json_at(keys, ki);
            const ity_json *role = key ? need(key, "role", ITY_JSON_STR, err, errlen) : NULL;
            const ity_json *active = key ? need(key, "active", ITY_JSON_BOOL, err, errlen) : NULL;
            const ity_json *flags = key ? need(key, "flags", ITY_JSON_INT, err, errlen) : NULL;
            const ity_json *algorithm = key ? need(key, "algorithm", ITY_JSON_INT, err, errlen) : NULL;
            const ity_json *priv = key ? need(key, "private", ITY_JSON_STR, err, errlen) : NULL;
            const ity_json *pub = key ? need(key, "public", ITY_JSON_STR, err, errlen) : NULL;
            const ity_json *activated = key ? ity_json_object_get(key, "activated") : NULL;
            const ity_dnssec_alg *alg = NULL;
            uint8_t *priv_raw = NULL;
            uint8_t *pub_raw = NULL;
            size_t priv_len = 0;
            size_t pub_len = 0;
            if (!role || !active || !flags || !algorithm || !priv || !pub)
                goto fail;
            alg = ity_dnssec_by_number((int)algorithm->integer);
            if (!alg || algorithm->integer != alg->number) {
                snprintf(err, errlen, "zone %s key algorithm must be 13 or 14", dst->name);
                goto fail;
            }
            if (zone_algorithm == 0)
                zone_algorithm = alg->number;
            else if (zone_algorithm != alg->number) {
                snprintf(err, errlen, "zone %s mixes key algorithms", dst->name);
                goto fail;
            }
            int ksk = strcmp(role->string, "ksk") == 0;
            if (!ksk && strcmp(role->string, "zsk") != 0) {
                snprintf(err, errlen, "zone %s has a bad key role", dst->name);
                goto fail;
            }
            if (ity_b64_decode(priv->string, &priv_raw, &priv_len) != 0 || priv_len != alg->scalar_octets ||
                ity_b64_decode(pub->string, &pub_raw, &pub_len) != 0 || pub_len != alg->scalar_octets * 2) {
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
                ity_key_from_raw(alg, priv_raw, priv_len, pub_raw, pub_len, dst->keys[ki].flags, dst->apex);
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
            ldns_rr_set_ttl(dnskey, dst->ttl_max);
            ldns_rr_list_push_rr(dst->dnskeys, dnskey);
            if (dst->keys[ki].active && ksk)
                active_ksk++;
            if (dst->keys[ki].active && !ksk)
                active_zsk++;
        }
        dst->algorithm = (uint8_t)zone_algorithm;
        if (active_ksk < 1 || active_zsk < 1) {
            snprintf(err, errlen, "zone %s needs an active KSK and an active ZSK", dst->name);
            goto fail;
        }
    }
    defaults_clear(&defaults);
    ity_json_free(root);
    atomic_init(&cfg->refs, 1);
    *out = cfg;
    return 0;

fail:
    defaults_clear(&defaults);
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
        if (!ity_knot_ready() && ity_knot_apply(held) != 0)
            ity_log(LOG_ERR, "knot reload failed after an unchanged config");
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
    if (ity_load_config(result.body, result.body_length, &cfg, err, sizeof err) != 0) {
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
    if (ity_knot_apply(cfg) != 0)
        ity_log(LOG_ERR, "knot reload failed after config generation %ld", generation);
    ity_log(LOG_NOTICE, "loaded config generation %ld (%d zones)", generation, nzones);
    return 1;
}
