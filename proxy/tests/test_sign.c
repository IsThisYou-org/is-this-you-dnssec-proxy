#include "ity.h"

#include "b64.h"

#include <arpa/inet.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 2010-08-20T00:00:00Z, inside the RFC 6605 section 6.2 validity window. */
#define RFC6605_CHECK_TIME ((time_t)1282262400)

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

static int pin_algorithms(void)
{
    const ity_dnssec_alg *p256 = ity_dnssec_by_number(13);
    const ity_dnssec_alg *p384 = ity_dnssec_by_number(14);
    if (!p256 || p256->number != 13 || p256->scalar_octets != 32 || p256->curve_nid != NID_X9_62_prime256v1)
        return fail("algorithm 13 is not ECDSA P-256");
    if (p256->ldns_algorithm != LDNS_SIGN_ECDSAP256SHA256)
        return fail("algorithm 13 is not LDNS_SIGN_ECDSAP256SHA256");
    if (!p384 || p384->number != 14 || p384->scalar_octets != 48 || p384->curve_nid != NID_secp384r1)
        return fail("algorithm 14 is not ECDSA P-384");
    if (p384->ldns_algorithm != LDNS_SIGN_ECDSAP384SHA384)
        return fail("algorithm 14 is not LDNS_SIGN_ECDSAP384SHA384");
    if (ity_dnssec_by_number(0) || ity_dnssec_by_number(12) || ity_dnssec_by_number(15))
        return fail("an algorithm other than 13 or 14 was accepted");
    return 0;
}

static int signature_matches(const ldns_rr *rrsig, const ity_dnssec_alg *alg)
{
    ldns_rdf *algorithm = ldns_rr_rrsig_algorithm(rrsig);
    ldns_rdf *signature = ldns_rr_rrsig_sig(rrsig);
    if (!algorithm || ldns_rdf2native_int8(algorithm) != alg->number)
        return fail("RRSIG algorithm is not the zone algorithm");
    if (!signature || ldns_rdf_size(signature) != alg->scalar_octets * 2)
        return fail("RRSIG is not an r||s signature for the zone algorithm");
    return 0;
}

static int generate_raw(const ity_dnssec_alg *alg, uint8_t *priv, uint8_t *pub)
{
    EC_KEY *ec = EC_KEY_new_by_curve_name(alg->curve_nid);
    const EC_GROUP *group;
    const BIGNUM *scalar;
    const EC_POINT *point;
    unsigned char encoded[1 + 96];
    size_t public_octets = alg->scalar_octets * 2;
    int rc = -1;
    if (!ec || !EC_KEY_generate_key(ec))
        goto done;
    group = EC_KEY_get0_group(ec);
    scalar = EC_KEY_get0_private_key(ec);
    point = EC_KEY_get0_public_key(ec);
    if (BN_bn2binpad(scalar, priv, (int)alg->scalar_octets) != (int)alg->scalar_octets)
        goto done;
    if (EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, encoded, 1 + public_octets, NULL) !=
        1 + public_octets)
        goto done;
    memcpy(pub, encoded + 1, public_octets);
    rc = 0;
done:
    EC_KEY_free(ec);
    return rc;
}

static int check_fresh_signature(const ity_dnssec_alg *alg)
{
    uint8_t private_key[48];
    uint8_t public_key[96];
    ldns_rdf *apex = NULL;
    ldns_key *key;
    ity_key slot;
    ity_zone zone;
    ldns_rr *address;
    ldns_rr_list *rrset;
    ldns_rr_list *sigs;
    ldns_rr *dnskey;
    ldns_rdf *rdata = NULL;
    ldns_rr *rrsig;

    if (generate_raw(alg, private_key, public_key) != 0)
        return fail("could not generate a key");
    if (ldns_str2rdf_dname(&apex, "example.test.") != LDNS_STATUS_OK)
        return fail("bad apex");
    key = ity_key_from_raw(alg, private_key, alg->scalar_octets, public_key, alg->scalar_octets * 2, 256, apex);
    if (!key)
        return fail("ity_key_from_raw rejected a key on its own curve");
    memset(&slot, 0, sizeof slot);
    memset(&zone, 0, sizeof zone);
    slot.active = 1;
    slot.flags = 256;
    slot.key = key;
    slot.tag = ldns_key_keytag(key);
    zone.apex = apex;
    zone.algorithm = alg->number;
    zone.rrsig_validity = 7200;
    zone.ttl_cap = 300;
    zone.keys = &slot;
    zone.nkeys = 1;

    address = ldns_rr_new();
    ldns_rr_set_type(address, LDNS_RR_TYPE_A);
    ldns_rr_set_class(address, LDNS_RR_CLASS_IN);
    ldns_rr_set_ttl(address, 45);
    ldns_rr_set_owner(address, ldns_rdf_clone(apex));
    if (ldns_str2rdf_a(&rdata, "192.0.2.10") != LDNS_STATUS_OK)
        return fail("bad address");
    ldns_rr_push_rdf(address, rdata);
    rrset = ldns_rr_list_new();
    ldns_rr_list_push_rr(rrset, address);
    sigs = ity_sign(&zone, rrset, 0);
    if (!sigs || ldns_rr_list_rr_count(sigs) != 1)
        return fail("signer did not produce one RRSIG");
    rrsig = ldns_rr_list_rr(sigs, 0);
    if (signature_matches(rrsig, alg) != 0)
        return 1;
    dnskey = ldns_key2rr(key);
    ldns_rr_set_class(dnskey, LDNS_RR_CLASS_IN);
    if (!dnskey || ldns_rdf2native_int8(ldns_rr_dnskey_algorithm(dnskey)) != alg->number)
        return fail("DNSKEY algorithm is not the zone algorithm");
    if (ldns_rdf_size(ldns_rr_dnskey_key(dnskey)) != alg->scalar_octets * 2)
        return fail("DNSKEY public key is not X||Y");
    if (ldns_verify_rrsig(rrset, rrsig, dnskey) != LDNS_STATUS_OK)
        return fail("fresh signature did not verify");
    if (ldns_rdf2native_int32(ldns_rr_rrsig_expiration(rrsig)) -
            ldns_rdf2native_int32(ldns_rr_rrsig_inception(rrsig)) !=
        7200)
        return fail("RRSIG lifetime is not the zone validity");
    return 0;
}

static ldns_rr *rr_from_text(const char *text)
{
    ldns_rr *rr = NULL;
    if (ldns_rr_new_frm_str(&rr, text, 0, NULL, NULL) != LDNS_STATUS_OK)
        return NULL;
    return rr;
}

static int decode_exact(const char *text, size_t expect, uint8_t **out)
{
    size_t length = 0;
    *out = NULL;
    if (ity_b64_decode(text, out, &length) != 0 || length != expect) {
        free(*out);
        *out = NULL;
        return -1;
    }
    return 0;
}

/* RFC 6605 section 6.2. The published RRSIG must verify with the key we
 * rebuild, which checks the raw scalar, the X||Y public key, algorithm 14,
 * and a 96-octet signature.
 */
static int check_rfc6605(void)
{
    const ity_dnssec_alg *alg = ity_dnssec_by_number(14);
    static const char private_b64[] = "WURgWHCcYIYUPWgeLmiPY2DJJk02vgrmTfitxgqcL4vwW7BOrbawVmVe0d9V94SR";
    static const char public_b64[] = "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1"
                                     "w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8"
                                     "/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40";
    static const char address_text[] = "www.example.net. 3600 IN A 192.0.2.1";
    static const char rrsig_text[] = "www.example.net. 3600 IN RRSIG A 14 3 3600 "
                                     "20100909102025 20100812102025 10771 example.net. "
                                     "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP"
                                     "95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuz"
                                     "WTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm";
    uint8_t *private_key = NULL;
    uint8_t *public_key = NULL;
    ldns_rdf *apex = NULL;
    ldns_key *key = NULL;
    ldns_rr *dnskey = NULL;
    ldns_rr *address = NULL;
    ldns_rr *rrsig = NULL;
    ldns_rr_list *rrset = NULL;
    ldns_status status;
    int rc = 1;

    if (!alg)
        return fail("algorithm 14 is missing");
    if (decode_exact(private_b64, alg->scalar_octets, &private_key) != 0)
        return fail("RFC 6605 private key is not a 48-octet scalar");
    if (decode_exact(public_b64, alg->scalar_octets * 2, &public_key) != 0) {
        free(private_key);
        return fail("RFC 6605 public key is not 96 octets");
    }
    if (ldns_str2rdf_dname(&apex, "example.net.") != LDNS_STATUS_OK)
        goto out;
    key = ity_key_from_raw(alg, private_key, alg->scalar_octets, public_key, alg->scalar_octets * 2, 257, apex);
    if (!key) {
        fail("RFC 6605 key did not load");
        goto out;
    }
    if (ldns_key_keytag(key) != 10771) {
        fail("RFC 6605 key tag is not 10771");
        goto out;
    }
    dnskey = ldns_key2rr(key);
    if (!dnskey) {
        fail("RFC 6605 DNSKEY could not be built");
        goto out;
    }
    ldns_rr_set_class(dnskey, LDNS_RR_CLASS_IN);
    address = rr_from_text(address_text);
    rrsig = rr_from_text(rrsig_text);
    if (!address || !rrsig) {
        fail("RFC 6605 records did not parse");
        goto out;
    }
    if (signature_matches(rrsig, alg) != 0)
        goto out;
    if (ldns_rdf2native_int16(ldns_rr_rrsig_keytag(rrsig)) != 10771) {
        fail("RFC 6605 RRSIG key tag is not 10771");
        goto out;
    }
    rrset = ldns_rr_list_new();
    ldns_rr_list_push_rr(rrset, address);
    address = NULL;
    status = ldns_verify_rrsig_time(rrset, rrsig, dnskey, RFC6605_CHECK_TIME);
    if (status != LDNS_STATUS_OK) {
        fprintf(stderr, "RFC 6605 signature did not verify: %s\n", ldns_get_errorstr_by_id(status));
        goto out;
    }
    rc = 0;

out:
    ldns_rr_list_free(rrset);
    ldns_rr_free(address);
    ldns_rr_free(rrsig);
    ldns_rr_free(dnskey);
    if (key)
        ldns_key_deep_free(key);
    ldns_rdf_deep_free(apex);
    free(private_key);
    free(public_key);
    return rc;
}

static int b64_text(const uint8_t *raw, size_t length, char *out, size_t out_len)
{
    size_t need = 4 * ((length + 2) / 3) + 1;
    int n;
    if (need > out_len)
        return -1;
    n = EVP_EncodeBlock((unsigned char *)out, raw, (int)length);
    if (n < 0)
        return -1;
    out[n] = '\0';
    return 0;
}

static int append_key(char *json, size_t cap, const char *role, int flags, const ity_dnssec_alg *alg)
{
    uint8_t priv[48];
    uint8_t pub[96];
    char priv_b64[128];
    char pub_b64[256];
    size_t used = strlen(json);
    int wrote;
    if (generate_raw(alg, priv, pub) != 0)
        return -1;
    if (b64_text(priv, alg->scalar_octets, priv_b64, sizeof priv_b64) != 0)
        return -1;
    if (b64_text(pub, alg->scalar_octets * 2, pub_b64, sizeof pub_b64) != 0)
        return -1;
    wrote = snprintf(json + used, cap - used,
                     "%s{\"role\":\"%s\",\"active\":true,\"flags\":%d,\"algorithm\":%u,"
                     "\"private\":\"%s\",\"public\":\"%s\",\"activated\":1}",
                     used && json[used - 1] != '[' ? "," : "", role, flags, alg->number, priv_b64, pub_b64);
    if (wrote < 0 || (size_t)wrote >= cap - used)
        return -1;
    return 0;
}

/* Build a one-zone document and return it in json. The caller signs it. */
static int document_for(const ity_dnssec_alg *alg, const char *name, char *json, size_t cap)
{
    int wrote = snprintf(json, cap,
                         "{\"generation\":1,\"zones\":[{\"name\":\"%s\",\"rrsig_validity\":7200,"
                         "\"ttl_cap\":300,\"upstreams\":[{\"address\":\"192.0.2.1\",\"port\":53}],\"keys\":[",
                         name);
    if (wrote < 0 || (size_t)wrote >= cap)
        return -1;
    if (append_key(json, cap, "ksk", 257, alg) != 0 || append_key(json, cap, "zsk", 256, alg) != 0)
        return -1;
    wrote = snprintf(json + strlen(json), cap - strlen(json), "]}]}");
    if (wrote < 0 || (size_t)wrote >= cap - strlen(json))
        return -1;
    return 0;
}

static ldns_rr *dnskey_sep(ity_zone *zone, int sep)
{
    size_t count = ldns_rr_list_rr_count(zone->dnskeys);
    for (size_t i = 0; i < count; i++) {
        ldns_rr *rr = ldns_rr_list_rr(zone->dnskeys, i);
        ldns_rdf *flags = ldns_rr_rdf(rr, 0);
        int is_sep = flags && (ldns_rdf2native_int16(flags) & 1);
        if (is_sep == sep)
            return rr;
    }
    return NULL;
}

static int sign_owner(ity_zone *zone, const ity_dnssec_alg *alg, int use_ksk, ldns_rr *owned)
{
    ldns_rr_list *rrset = ldns_rr_list_new();
    ldns_rr_list *sigs;
    ldns_rr *rrsig;
    ldns_rr *dnskey = dnskey_sep(zone, use_ksk);
    int rc = 1;
    if (!rrset || !dnskey)
        return fail("missing RRset or DNSKEY");
    ldns_rr_list_push_rr(rrset, owned);
    sigs = ity_sign(zone, rrset, use_ksk);
    if (!sigs || ldns_rr_list_rr_count(sigs) != 1) {
        fail("signer did not produce one RRSIG");
        goto done;
    }
    rrsig = ldns_rr_list_rr(sigs, 0);
    if (signature_matches(rrsig, alg) != 0)
        goto done;
    if (ldns_verify_rrsig(rrset, rrsig, dnskey) != LDNS_STATUS_OK) {
        fail("loaded-zone signature did not verify");
        goto done;
    }
    rc = 0;
done:
    if (sigs)
        ldns_rr_list_deep_free(sigs);
    if (rrset)
        ldns_rr_list_deep_free(rrset);
    return rc;
}

static int check_loaded_zone(const ity_dnssec_alg *alg)
{
    char json[8192];
    char err[256];
    ity_config *cfg = NULL;
    ity_zone *zone;
    ldns_rr *address;
    ldns_rdf *rdata = NULL;
    ldns_rr *dnskey;
    err[0] = '\0';
    if (document_for(alg, "example.test.", json, sizeof json) != 0)
        return fail("could not build a config document");
    if (ity_load_config(json, strlen(json), &cfg, err, sizeof err) != 0) {
        fprintf(stderr, "config rejected: %s\n", err);
        return 1;
    }
    if (cfg->nzones != 1 || cfg->zones[0].algorithm != alg->number) {
        ity_config_release(cfg);
        return fail("loaded zone algorithm is wrong");
    }
    zone = &cfg->zones[0];
    address = ldns_rr_new();
    ldns_rr_set_type(address, LDNS_RR_TYPE_A);
    ldns_rr_set_class(address, LDNS_RR_CLASS_IN);
    ldns_rr_set_ttl(address, 60);
    ldns_rr_set_owner(address, ldns_rdf_clone(zone->apex));
    if (ldns_str2rdf_a(&rdata, "192.0.2.10") != LDNS_STATUS_OK) {
        ity_config_release(cfg);
        return fail("bad address");
    }
    ldns_rr_push_rdf(address, rdata);
    if (sign_owner(zone, alg, 0, address) != 0) {
        ity_config_release(cfg);
        return 1;
    }
    dnskey = ldns_rr_clone(dnskey_sep(zone, 1));
    if (!dnskey) {
        ity_config_release(cfg);
        return fail("KSK DNSKEY is missing");
    }
    if (sign_owner(zone, alg, 1, dnskey) != 0) {
        ity_config_release(cfg);
        return 1;
    }
    ity_config_release(cfg);
    return 0;
}

static int check_two_zones(void)
{
    const ity_dnssec_alg *p256 = ity_dnssec_by_number(13);
    const ity_dnssec_alg *p384 = ity_dnssec_by_number(14);
    char json[8192];
    char err[256];
    ity_config *cfg = NULL;
    int wrote;
    err[0] = '\0';
    wrote = snprintf(json, sizeof json, "{\"generation\":1,\"zones\":[");
    if (wrote < 0)
        return fail("could not start a two-zone document");
    wrote = snprintf(json + strlen(json), sizeof json - strlen(json),
                     "{\"name\":\"one.test.\",\"rrsig_validity\":7200,\"ttl_cap\":300,"
                     "\"upstreams\":[{\"address\":\"192.0.2.1\",\"port\":53}],\"keys\":[");
    if (wrote < 0 || append_key(json, sizeof json, "ksk", 257, p256) != 0 ||
        append_key(json, sizeof json, "zsk", 256, p256) != 0)
        return fail("could not add the algorithm 13 zone");
    wrote = snprintf(json + strlen(json), sizeof json - strlen(json),
                     "]},{\"name\":\"two.test.\",\"rrsig_validity\":7200,\"ttl_cap\":300,"
                     "\"upstreams\":[{\"address\":\"192.0.2.1\",\"port\":53}],\"keys\":[");
    if (wrote < 0 || append_key(json, sizeof json, "ksk", 257, p384) != 0 ||
        append_key(json, sizeof json, "zsk", 256, p384) != 0)
        return fail("could not add the algorithm 14 zone");
    wrote = snprintf(json + strlen(json), sizeof json - strlen(json), "]}]}");
    if (wrote < 0)
        return fail("could not finish a two-zone document");
    if (ity_load_config(json, strlen(json), &cfg, err, sizeof err) != 0) {
        fprintf(stderr, "two-zone config rejected: %s\n", err);
        return 1;
    }
    if (cfg->nzones != 2 || cfg->zones[0].algorithm != 13 || cfg->zones[1].algorithm != 14) {
        ity_config_release(cfg);
        return fail("zones did not keep their own algorithms");
    }
    ity_config_release(cfg);
    return 0;
}

static int expect_reject(const char *json, const char *snippet)
{
    ity_config *cfg = NULL;
    char err[256];
    err[0] = '\0';
    if (ity_load_config(json, strlen(json), &cfg, err, sizeof err) == 0) {
        ity_config_release(cfg);
        return fail("config was accepted");
    }
    if (!strstr(err, snippet)) {
        fprintf(stderr, "unexpected error: %s\n", err);
        return 1;
    }
    return 0;
}

static int check_local_copy_fields(void)
{
    const ity_dnssec_alg *p256 = ity_dnssec_by_number(13);
    char json[8192];
    char err[256];
    ity_config *cfg = NULL;
    struct sockaddr_in *in;
    if (document_for(p256, "example.test.", json, sizeof json) != 0)
        return fail("could not build a default local_copy document");
    if (ity_load_config(json, strlen(json), &cfg, err, sizeof err) != 0)
        return fail("default local_copy document was rejected");
    if (cfg->zones[0].local_copy || cfg->zones[0].nupstreams != 1 || cfg->zones[0].tsig.name) {
        ity_config_release(cfg);
        return fail("omitted local_copy was not left off");
    }
    ity_config_release(cfg);

    if (snprintf(json, sizeof json,
                 "{\"generation\":1,\"zones\":[{\"name\":\"example.test.\",\"rrsig_validity\":7200,"
                 "\"ttl_cap\":300,\"local_copy\":true,\"tsig\":{\"name\":\"xfer.test.\","
                 "\"algorithm\":\"hmac-sha256\",\"secret\":\"c2VjcmV0LXZhbHVlLWZvci10ZXN0cw==\"},"
                 "\"upstreams\":[{\"address\":\"192.0.2.1\",\"port\":53}],\"keys\":[") < 0)
        return fail("could not start a local_copy document");
    if (append_key(json, sizeof json, "ksk", 257, p256) != 0 || append_key(json, sizeof json, "zsk", 256, p256) != 0)
        return fail("could not add keys to a local_copy document");
    if (snprintf(json + strlen(json), sizeof json - strlen(json), "]}]}") < 0)
        return fail("could not finish a local_copy document");
    err[0] = '\0';
    if (ity_load_config(json, strlen(json), &cfg, err, sizeof err) != 0) {
        fprintf(stderr, "local_copy config rejected: %s\n", err);
        return 1;
    }
    in = (struct sockaddr_in *)&cfg->zones[0].upstream[0].addr;
    if (!cfg->zones[0].local_copy || cfg->zones[0].nupstreams != 1 || cfg->zones[0].nnotify != 1 ||
        !cfg->zones[0].tsig.name || strcmp(cfg->zones[0].tsig.algorithm, "hmac-sha256") != 0 ||
        in->sin_family != AF_INET || ntohs(in->sin_port) != 5353) {
        ity_config_release(cfg);
        return fail("local_copy zone did not switch to the local Knot address");
    }
    ity_config_release(cfg);

    if (snprintf(json, sizeof json,
                 "{\"generation\":1,\"zones\":[{\"name\":\"example.test.\",\"rrsig_validity\":7200,"
                 "\"ttl_cap\":300,\"local_copy\":\"yes\","
                 "\"upstreams\":[{\"address\":\"192.0.2.1\",\"port\":53}],\"keys\":[") < 0)
        return fail("could not start a bad local_copy document");
    if (append_key(json, sizeof json, "ksk", 257, p256) != 0 || append_key(json, sizeof json, "zsk", 256, p256) != 0)
        return fail("could not add keys to a bad local_copy document");
    if (snprintf(json + strlen(json), sizeof json - strlen(json), "]}]}") < 0)
        return fail("could not finish a bad local_copy document");
    if (expect_reject(json, "local_copy is not a boolean") != 0)
        return 1;

    if (snprintf(json, sizeof json,
                 "{\"generation\":1,\"zones\":[{\"name\":\"example.test.\",\"rrsig_validity\":7200,"
                 "\"ttl_cap\":300,\"tsig\":{\"name\":\"xfer.test.\",\"algorithm\":\"hmac-md5\","
                 "\"secret\":\"c2VjcmV0LXZhbHVlLWZvci10ZXN0cw==\"},"
                 "\"upstreams\":[{\"address\":\"192.0.2.1\",\"port\":53}],\"keys\":[") < 0)
        return fail("could not start a bad tsig document");
    if (append_key(json, sizeof json, "ksk", 257, p256) != 0 || append_key(json, sizeof json, "zsk", 256, p256) != 0)
        return fail("could not add keys to a bad tsig document");
    if (snprintf(json + strlen(json), sizeof json - strlen(json), "]}]}") < 0)
        return fail("could not finish a bad tsig document");
    if (expect_reject(json, "tsig.algorithm") != 0)
        return 1;
    return 0;
}

static int check_rejections(void)
{
    const ity_dnssec_alg *p256 = ity_dnssec_by_number(13);
    const ity_dnssec_alg *p384 = ity_dnssec_by_number(14);
    char json[8192];
    char err[256];
    ity_config *cfg = NULL;
    static const char bad_algorithm[] =
        "{\"generation\":1,\"zones\":[{\"name\":\"example.test.\",\"rrsig_validity\":7200,"
        "\"ttl_cap\":300,\"upstreams\":[{\"address\":\"192.0.2.1\",\"port\":53}],\"keys\":["
        "{\"role\":\"ksk\",\"active\":true,\"flags\":257,\"algorithm\":15,\"private\":\"AAAA\",\"public\":\"AAAA\"},"
        "{\"role\":\"zsk\",\"active\":true,\"flags\":256,\"algorithm\":15,\"private\":\"AAAA\",\"public\":\"AAAA\"}"
        "]}]}";
    if (expect_reject(bad_algorithm, "algorithm must be 13 or 14") != 0)
        return 1;
    if (snprintf(json, sizeof json,
                 "{\"generation\":1,\"zones\":[{\"name\":\"example.test.\",\"rrsig_validity\":7200,"
                 "\"ttl_cap\":300,\"upstreams\":[{\"address\":\"192.0.2.1\",\"port\":53}],\"keys\":[") < 0)
        return fail("could not start a mixed-algorithm document");
    if (append_key(json, sizeof json, "ksk", 257, p256) != 0 || append_key(json, sizeof json, "zsk", 256, p384) != 0)
        return fail("could not build a mixed-algorithm document");
    if (snprintf(json + strlen(json), sizeof json - strlen(json), "]}]}") < 0)
        return fail("could not finish a mixed-algorithm document");
    if (expect_reject(json, "mixes key algorithms") != 0)
        return 1;
    /* A P-384 key presented as algorithm 13 is the wrong width. */
    err[0] = '\0';
    if (snprintf(json, sizeof json,
                 "{\"generation\":1,\"zones\":[{\"name\":\"example.test.\",\"rrsig_validity\":7200,"
                 "\"ttl_cap\":300,\"upstreams\":[{\"address\":\"192.0.2.1\",\"port\":53}],\"keys\":[") < 0)
        return fail("could not start a wrong-size document");
    if (append_key(json, sizeof json, "ksk", 257, p384) != 0)
        return fail("could not build a wrong-size document");
    /* Relabel the key we just wrote. The algorithm field is the only 14. */
    {
        char *slot = strstr(json, "\"algorithm\":14");
        if (!slot)
            return fail("wrong-size document has no algorithm 14");
        memcpy(slot, "\"algorithm\":13", strlen("\"algorithm\":13"));
    }
    if (append_key(json, sizeof json, "zsk", 256, p256) != 0)
        return fail("could not add the algorithm 13 ZSK");
    if (snprintf(json + strlen(json), sizeof json - strlen(json), "]}]}") < 0)
        return fail("could not finish a wrong-size document");
    if (ity_load_config(json, strlen(json), &cfg, err, sizeof err) == 0) {
        ity_config_release(cfg);
        return fail("wrong-size key was accepted");
    }
    if (!strstr(err, "wrong size") && !strstr(err, "mixes key algorithms")) {
        fprintf(stderr, "unexpected error: %s\n", err);
        return 1;
    }
    return 0;
}

int main(void)
{
    const ity_dnssec_alg *p256 = ity_dnssec_by_number(13);
    const ity_dnssec_alg *p384 = ity_dnssec_by_number(14);
    if (pin_algorithms() != 0)
        return 1;
    if (check_fresh_signature(p256) != 0)
        return 1;
    if (check_fresh_signature(p384) != 0)
        return 1;
    if (check_rfc6605() != 0)
        return 1;
    if (check_loaded_zone(p256) != 0)
        return 1;
    if (check_loaded_zone(p384) != 0)
        return 1;
    if (check_two_zones() != 0)
        return 1;
    if (check_rejections() != 0)
        return 1;
    if (check_local_copy_fields() != 0)
        return 1;
    return 0;
}
