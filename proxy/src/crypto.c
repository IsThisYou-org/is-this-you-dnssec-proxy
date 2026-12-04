#include "ity.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <stdlib.h>
#include <string.h>

/* ldns 1.8 signs ECDSA with the OpenSSL EC_KEY held inside an EVP_PKEY.
 * It picks the hash from the algorithm number (SHA-384 for algorithm 14)
 * and sizes r and s from the curve NID, so the key is built as an EC_KEY
 * rather than a provider-only EVP key.
 *
 * This is the only algorithm. RFC 4035 requires the KSK and the ZSK of a
 * zone to use one algorithm, and the proxy does not offer a choice.
 * scalar_octets is the private scalar and each of r and s. The DNS public
 * key (X||Y) and the signature (r||s) are both twice that.
 */
const ity_dnssec_alg ity_dnssec = {
    .number = 14, /* ECDSAP384SHA384, RFC 6605 */
    .curve_nid = NID_secp384r1,
    .scalar_octets = 48,
    .ldns_algorithm = LDNS_SIGN_ECDSAP384SHA384,
};

ldns_key *ity_key_from_raw(const uint8_t *private_key, size_t private_length, const uint8_t *public_key,
                           size_t public_length, uint16_t flags, ldns_rdf *apex)
{
    size_t public_octets = ity_dnssec.scalar_octets * 2;
    size_t encoded_size = 1 + public_octets;
    EC_KEY *ec = NULL;
    BIGNUM *scalar = NULL;
    EC_POINT *point = NULL;
    EVP_PKEY *pkey = NULL;
    ldns_key *key = NULL;
    ldns_rr *dnskey = NULL;
    ldns_rdf *rdata = NULL;
    const EC_GROUP *group = NULL;
    unsigned char *encoded = NULL;
    size_t encoded_length = 0;

    if (!private_key || !public_key || !apex)
        return NULL;
    if (private_length != ity_dnssec.scalar_octets || public_length != public_octets)
        return NULL;

    ec = EC_KEY_new_by_curve_name(ity_dnssec.curve_nid);
    scalar = BN_bin2bn(private_key, (int)private_length, NULL);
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
    encoded = malloc(encoded_size);
    if (!encoded)
        goto done;
    encoded_length = EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, encoded, encoded_size, NULL);
    /* Uncompressed SEC1 is 0x04 || X || Y. DNSKEY stores X || Y only. */
    if (encoded_length != encoded_size || encoded[0] != 0x04 || memcmp(encoded + 1, public_key, public_octets) != 0)
        goto done;
    pkey = EVP_PKEY_new();
    if (!pkey || !EVP_PKEY_assign_EC_KEY(pkey, ec))
        goto done;
    ec = NULL;
    key = ldns_key_new();
    if (!key)
        goto done;
    ldns_key_set_algorithm(key, ity_dnssec.ldns_algorithm);
    ldns_key_set_flags(key, flags);
    ldns_key_set_evp_key(key, pkey);
    pkey = NULL;
    ldns_key_set_pubkey_owner(key, ldns_rdf_clone(apex));
    dnskey = ldns_key2rr(key);
    if (!dnskey)
        goto done;
    rdata = ldns_rr_rdf(dnskey, 3);
    if (!rdata || ldns_rdf_size(rdata) != public_octets || memcmp(ldns_rdf_data(rdata), public_key, public_octets) != 0)
        goto done;
    ldns_key_set_keytag(key, ldns_calc_keytag(dnskey));
    ldns_rr_free(dnskey);
    free(encoded);
    BN_clear_free(scalar);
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
    BN_clear_free(scalar);
    free(encoded);
    return NULL;
}
