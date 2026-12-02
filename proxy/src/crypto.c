#include "ity.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <string.h>

/* ldns 1.8 still signs ECDSA through the OpenSSL EC_KEY object, so the key is
 * built that way rather than as a provider-only EVP key.
 */
ldns_key *ity_key_from_raw(const uint8_t *private_key, const uint8_t *public_key, uint16_t flags, ldns_rdf *apex)
{
    if (!private_key || !public_key || !apex)
        return NULL;
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *scalar = BN_bin2bn(private_key, 32, NULL);
    EC_POINT *point = NULL;
    EVP_PKEY *pkey = NULL;
    ldns_key *key = NULL;
    ldns_rr *dnskey = NULL;
    const EC_GROUP *group = NULL;
    unsigned char encoded[65];
    size_t encoded_length = 0;
    if (!ec || !scalar)
        goto done;
    if (!EC_KEY_set_private_key(ec, scalar))
        goto done;
    group = EC_KEY_get0_group(ec);
    point = EC_POINT_new(group);
    if (!point || !EC_POINT_mul(group, point, scalar, NULL, NULL, NULL))
        goto done;
    if (!EC_KEY_set_public_key(ec, point))
        goto done;
    encoded_length = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, encoded, sizeof encoded, NULL);
    if (encoded_length != 65 || memcmp(encoded + 1, public_key, 64) != 0)
        goto done;
    pkey = EVP_PKEY_new();
    if (!pkey || !EVP_PKEY_assign_EC_KEY(pkey, ec))
        goto done;
    ec = NULL;
    key = ldns_key_new();
    if (!key)
        goto done;
    ldns_key_set_algorithm(key, LDNS_SIGN_ECDSAP256SHA256);
    ldns_key_set_flags(key, flags);
    ldns_key_set_evp_key(key, pkey);
    pkey = NULL;
    ldns_key_set_pubkey_owner(key, ldns_rdf_clone(apex));
    dnskey = ldns_key2rr(key);
    if (!dnskey)
        goto done;
    ldns_rdf *rdata = ldns_rr_rdf(dnskey, 3);
    if (!rdata || ldns_rdf_size(rdata) != 64 || memcmp(ldns_rdf_data(rdata), public_key, 64) != 0)
        goto done;
    ldns_key_set_keytag(key, ldns_calc_keytag(dnskey));
    ldns_rr_free(dnskey);
    BN_free(scalar);
    EC_POINT_free(point);
    return key;

done:
    ldns_rr_free(dnskey);
    if (key)
        ldns_key_deep_free(key);
    else
        EVP_PKEY_free(pkey);
    EC_KEY_free(ec);
    EC_POINT_free(point);
    BN_free(scalar);
    return NULL;
}
