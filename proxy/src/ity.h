#ifndef ITY_H
#define ITY_H

#define OPENSSL_SUPPRESS_DEPRECATED 1

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include <ldns/ldns.h>

/* Parameters for one zone-signing algorithm. number is 13 (ECDSA P-256)
 * or 14 (ECDSA P-384), RFC 6605. A zone's KSK and ZSK share one of these.
 * scalar_octets is the width of the private scalar and of each signature
 * integer. The DNS public key and the signature are both twice that
 * (X||Y and r||s). curve_nid is the OpenSSL named curve.
 */
typedef struct {
    uint8_t number;
    int curve_nid;
    size_t scalar_octets;
    ldns_signing_algorithm ldns_algorithm;
} ity_dnssec_alg;

/* NULL when number is not 13 or 14. */
const ity_dnssec_alg *ity_dnssec_by_number(int number);

#define ITY_INCEPTION_SKEW 300u
#define ITY_UDP_MAX 1232u
#define ITY_CO_BIT 0x4000u
#define ITY_NXNAME 128
#define ITY_EDE_INVALID_QUERY 30
#define ITY_UPSTREAM_MAX 8
#define ITY_HTTP_TIMEOUT_MS 10000
#define ITY_KNOT_ADDR "127.0.0.1"
#define ITY_KNOT_PORT 5353
#define ITY_KNOT_DIR "/dev/shm/knot"
#define ITY_KNOT_CONF "/dev/shm/knot/knot.conf"
#define ITY_KNOT_STORE "/opt/data/knot"
#define ITY_TSIG_NAME_MAX 255
#define ITY_TSIG_SECRET_MAX 256

typedef struct {
    struct sockaddr_storage addr;
    socklen_t length;
} ity_upstream;

typedef struct {
    char *name;
    char *algorithm;
    char *secret;
} ity_tsig;

typedef struct {
    int ksk;
    int active;
    uint16_t flags;
    uint16_t tag;
    uint32_t activated;
    ldns_key *key;
} ity_key;

typedef struct {
    char *name;
    ldns_rdf *apex;
    uint32_t rrsig_validity;
    uint32_t ttl_cap;
    /* Resolved bounds. ttl_max falls back to ttl_cap. ttl_min 0 means do not raise. */
    uint32_t ttl_max;
    uint32_t ttl_min;
    /* Set when a zone override or the config default supplied the list.
     * Unset means the NODATA bitmap is the broad fallback.
     */
    ldns_rr_type *apex_types;
    size_t n_apex_types;
    int apex_types_set;
    ldns_rr_type *below_types;
    size_t n_below_types;
    int below_types_set;
    ity_upstream *upstream;
    int nupstreams;
    /* Primaries from the head end. Used as NOTIFY senders when local_copy is set. */
    ity_upstream *notify_from;
    int nnotify;
    int local_copy;
    ity_tsig tsig;
    ity_key *keys;
    int nkeys;
    /* 13 or 14. Every key in the zone uses this algorithm. */
    uint8_t algorithm;
    ldns_rr_list *dnskeys;
} ity_zone;

typedef struct ity_config {
    atomic_int refs;
    long generation;
    ity_zone *zones;
    int nzones;
} ity_config;

void ity_log_init(int also_stderr);
void ity_log(int priority, const char *fmt, ...);

ity_config *ity_config_acquire(void);
void ity_config_release(ity_config *cfg);
void ity_config_install(ity_config *cfg);

/* Read the head-end token once. The recommended path is /run/secrets/ity_token. */
int ity_token_load(const char *path, char **token_out);

int ity_http_configure(const char *url, const char *token, const char *ca_file);
/* 1 = new config installed, 0 = not modified, -1 = error, -2 = rejected. */
int ity_fetch_install(int *http_status);

ldns_pkt *ity_upstream_query(ity_zone *zone, const ldns_rdf *qname, ldns_rr_type qtype);

/* Check every upstream once, then every 30 seconds until join. */
int ity_upstream_start(void);
void ity_upstream_join(void);

void ity_install_signals(void);
int ity_stopping(void);

int ity_b64_decode(const char *text, uint8_t **out, size_t *out_length);
ldns_key *ity_key_from_raw(const ity_dnssec_alg *alg, const uint8_t *private_key, size_t private_length,
                           const uint8_t *public_key, size_t public_length, uint16_t flags, ldns_rdf *apex);

/* Parse a config document. On success *out holds one reference. */
int ity_load_config(const char *text, size_t length, ity_config **out, char *err, size_t errlen);

ldns_rr_list *ity_sign(ity_zone *zone, ldns_rr_list *rrset, int use_ksk);

int ity_ordinary_type(unsigned type);
size_t ity_nxname_types(ldns_rr_type *out, size_t cap);
size_t ity_nodata_types(ldns_rr_type qtype, ldns_rr_type *out, size_t cap);
size_t ity_listed_nodata_types(const ldns_rr_type *listed, size_t nlisted, ldns_rr_type qtype, ldns_rr_type *out,
                               size_t cap);
size_t ity_referral_types(ldns_rr_type *out, size_t cap);
ldns_rr *ity_make_nsec(const ldns_rdf *owner, const ldns_rdf *next_name, uint32_t ttl, const ldns_rr_type *types,
                       size_t ntypes);

int ity_answer(ity_config *cfg, const uint8_t *query, size_t query_length, uint8_t **out, size_t *out_length, int udp);

int ity_packet_opcode(const uint8_t *query, size_t query_length);
int ity_notify(ity_config *cfg, const uint8_t *query, size_t query_length, const struct sockaddr_storage *peer,
               socklen_t peerlen, int udp, uint8_t **out, size_t *out_length);

/* Write knot.conf for the current zones and ask Knot to reload. cfg may be NULL. */
int ity_knot_apply(const ity_config *cfg);
int ity_knot_ready(void);
int ity_knot_write(const ity_config *cfg, const char *path);

/* Bind the DNS sockets. Must run as root when the port is 53. */
int ity_listen(void);
int ity_serve(int poll_seconds);

/* Drop root after the sockets are bound and before any config fetch. */
int ity_drop_privileges(const char *username);

#endif
