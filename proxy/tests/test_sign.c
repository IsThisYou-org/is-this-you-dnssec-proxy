#include "ity.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP *group;
    const BIGNUM *scalar;
    const EC_POINT *point;
    unsigned char private_key[32];
    unsigned char encoded[65];
    ldns_rdf *apex = NULL;
    ldns_key *key;
    ity_key slot;
    ity_zone zone;
    ldns_rr *address;
    ldns_rr_list *rrset;
    ldns_rr_list *sigs;
    ldns_rr *dnskey;
    ldns_rdf *rdata = NULL;

    if (!ec || !EC_KEY_generate_key(ec))
        return 1;
    group = EC_KEY_get0_group(ec);
    scalar = EC_KEY_get0_private_key(ec);
    point = EC_KEY_get0_public_key(ec);
    if (BN_bn2binpad(scalar, private_key, 32) != 32)
        return 1;
    if (EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, encoded, sizeof encoded, NULL) != 65)
        return 1;
    if (ldns_str2rdf_dname(&apex, "example.test.") != LDNS_STATUS_OK)
        return 1;
    key = ity_key_from_raw(private_key, encoded + 1, 256, apex);
    if (!key)
        return 1;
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
        return 1;
    ldns_rr_push_rdf(address, rdata);
    rrset = ldns_rr_list_new();
    ldns_rr_list_push_rr(rrset, address);
    sigs = ity_sign(&zone, rrset, 0);
    if (!sigs || ldns_rr_list_rr_count(sigs) != 1)
        return 1;
    dnskey = ldns_key2rr(key);
    ldns_rr_set_class(dnskey, LDNS_RR_CLASS_IN);
    if (ldns_verify_rrsig(rrset, ldns_rr_list_rr(sigs, 0), dnskey) != LDNS_STATUS_OK) {
        fprintf(stderr, "signature did not verify\n");
        return 1;
    }
    if (ldns_rdf2native_int32(ldns_rr_rrsig_expiration(ldns_rr_list_rr(sigs, 0))) -
            ldns_rdf2native_int32(ldns_rr_rrsig_inception(ldns_rr_list_rr(sigs, 0))) !=
        7200)
        return 1;
    return 0;
}
