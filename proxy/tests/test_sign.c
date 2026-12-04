#include "ity.h"

#include "b64.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 2010-08-20T00:00:00Z, inside the RFC 6605 section 6.2 validity window. */
#define RFC6605_CHECK_TIME ((time_t)1282262400)

static int fail(const char *message)
{
    fprintf(stderr, "%s\n", message);
    return 1;
}

static int pin_algorithm(void)
{
    if (ity_dnssec.number != 14 || ity_dnssec.scalar_octets != 48)
        return fail("DNSSEC table is not ECDSA P-384 / algorithm 14");
    if (ity_dnssec.curve_nid != NID_secp384r1)
        return fail("DNSSEC table curve is not P-384");
    if (ity_dnssec.ldns_algorithm != LDNS_SIGN_ECDSAP384SHA384)
        return fail("DNSSEC table is not LDNS_SIGN_ECDSAP384SHA384");
    return 0;
}

static int signature_is_p384(const ldns_rr *rrsig)
{
    ldns_rdf *algorithm = ldns_rr_rrsig_algorithm(rrsig);
    ldns_rdf *signature = ldns_rr_rrsig_sig(rrsig);
    size_t expect = ity_dnssec.scalar_octets * 2;
    if (!algorithm || ldns_rdf2native_int8(algorithm) != ity_dnssec.number)
        return fail("RRSIG algorithm is not the configured algorithm");
    if (!signature || ldns_rdf_size(signature) != expect)
        return fail("RRSIG is not a 96-octet r||s signature");
    return 0;
}

static int check_fresh_signature(void)
{
    size_t scalar_octets = ity_dnssec.scalar_octets;
    size_t public_octets = scalar_octets * 2;
    unsigned char private_key[scalar_octets];
    unsigned char encoded[1 + public_octets];
    EC_KEY *ec = EC_KEY_new_by_curve_name(ity_dnssec.curve_nid);
    const EC_GROUP *group;
    const BIGNUM *scalar;
    const EC_POINT *point;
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

    if (!ec || !EC_KEY_generate_key(ec))
        return fail("could not generate a P-384 key");
    group = EC_KEY_get0_group(ec);
    scalar = EC_KEY_get0_private_key(ec);
    point = EC_KEY_get0_public_key(ec);
    if (BN_bn2binpad(scalar, private_key, (int)scalar_octets) != (int)scalar_octets)
        return fail("private scalar did not fit");
    if (EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, encoded, sizeof encoded, NULL) != sizeof encoded)
        return fail("public point was not the uncompressed size");
    if (ldns_str2rdf_dname(&apex, "example.test.") != LDNS_STATUS_OK)
        return fail("bad apex");
    key = ity_key_from_raw(private_key, scalar_octets, encoded + 1, public_octets, 256, apex);
    if (!key)
        return fail("ity_key_from_raw rejected a key on its own curve");
    memset(&slot, 0, sizeof slot);
    memset(&zone, 0, sizeof zone);
    slot.active = 1;
    slot.flags = 256;
    slot.key = key;
    slot.tag = ldns_key_keytag(key);
    zone.apex = apex;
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
    if (signature_is_p384(rrsig) != 0)
        return 1;
    dnskey = ldns_key2rr(key);
    ldns_rr_set_class(dnskey, LDNS_RR_CLASS_IN);
    if (!dnskey || ldns_rdf2native_int8(ldns_rr_dnskey_algorithm(dnskey)) != ity_dnssec.number)
        return fail("DNSKEY algorithm is not the configured algorithm");
    if (ldns_rdf_size(ldns_rr_dnskey_key(dnskey)) != public_octets)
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

    if (decode_exact(private_b64, ity_dnssec.scalar_octets, &private_key) != 0)
        return fail("RFC 6605 private key is not a 48-octet scalar");
    if (decode_exact(public_b64, ity_dnssec.scalar_octets * 2, &public_key) != 0) {
        free(private_key);
        return fail("RFC 6605 public key is not 96 octets");
    }
    if (ldns_str2rdf_dname(&apex, "example.net.") != LDNS_STATUS_OK)
        goto out;
    key = ity_key_from_raw(private_key, ity_dnssec.scalar_octets, public_key, ity_dnssec.scalar_octets * 2, 257, apex);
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
    if (signature_is_p384(rrsig) != 0)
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

int main(void)
{
    if (pin_algorithm() != 0)
        return 1;
    if (check_fresh_signature() != 0)
        return 1;
    if (check_rfc6605() != 0)
        return 1;
    return 0;
}
