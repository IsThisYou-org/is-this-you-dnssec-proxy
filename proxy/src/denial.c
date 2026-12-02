#include "ity.h"

/* NODATA proofs list every ordinary type except the one that was asked for.
 * The proxy does not hold the zone, so it cannot know the exact set. Setting
 * the other bits keeps this one proof from denying types the upstream may
 * still have. Meta-types stay clear. NXDOMAIN proofs are the RFC 9824 set.
 */

static int meta_type(unsigned type)
{
    if (type == 0 || type == 41)
        return 1;
    if (type >= 128 && type <= 255)
        return 1;
    return 0;
}

size_t ity_nxname_types(ldns_rr_type *out, size_t cap)
{
    if (cap < 3)
        return 0;
    out[0] = LDNS_RR_TYPE_RRSIG;
    out[1] = LDNS_RR_TYPE_NSEC;
    out[2] = (ldns_rr_type)ITY_NXNAME;
    return 3;
}

size_t ity_referral_types(ldns_rr_type *out, size_t cap)
{
    if (cap < 3)
        return 0;
    out[0] = LDNS_RR_TYPE_NS;
    out[1] = LDNS_RR_TYPE_RRSIG;
    out[2] = LDNS_RR_TYPE_NSEC;
    return 3;
}

size_t ity_nodata_types(ldns_rr_type qtype, ldns_rr_type *out, size_t cap)
{
    size_t n = 0;
    for (unsigned type = 1; type <= 1023 && n < cap; type++) {
        if (type == qtype || meta_type(type))
            continue;
        out[n++] = (ldns_rr_type)type;
    }
    return n;
}

ldns_rr *ity_make_nsec(const ldns_rdf *owner, const ldns_rdf *next_name, uint32_t ttl, const ldns_rr_type *types,
                       size_t ntypes)
{
    if (!owner || !next_name || ntypes == 0)
        return NULL;
    ldns_rr *nsec = ldns_rr_new();
    ldns_rdf *bitmap = ldns_dnssec_create_nsec_bitmap((ldns_rr_type *)types, ntypes, LDNS_RR_TYPE_NSEC);
    if (!nsec || !bitmap) {
        ldns_rdf_deep_free(bitmap);
        ldns_rr_free(nsec);
        return NULL;
    }
    ldns_rr_set_type(nsec, LDNS_RR_TYPE_NSEC);
    ldns_rr_set_class(nsec, LDNS_RR_CLASS_IN);
    ldns_rr_set_ttl(nsec, ttl);
    ldns_rr_set_owner(nsec, ldns_rdf_clone(owner));
    ldns_rr_push_rdf(nsec, ldns_rdf_clone(next_name));
    ldns_rr_push_rdf(nsec, bitmap);
    return nsec;
}
