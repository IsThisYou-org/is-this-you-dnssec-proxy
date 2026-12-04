#include "ity.h"

/* NODATA proofs name the types that exist at the owner, plus RRSIG and NSEC.
 * A configured list is that set. Without one, the bitmap is every ordinary
 * type except the query type, so one proof cannot deny a type the upstream
 * might still hold. Meta-types stay clear. NXDOMAIN proofs are the RFC 9824 set.
 */

int ity_ordinary_type(unsigned type)
{
    if (type == 0 || type == 41)
        return 0;
    if (type >= 128 && type <= 255)
        return 0;
    return 1;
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
        if (type == qtype || !ity_ordinary_type(type))
            continue;
        out[n++] = (ldns_rr_type)type;
    }
    return n;
}

size_t ity_listed_nodata_types(const ldns_rr_type *listed, size_t nlisted, ldns_rr_type qtype, ldns_rr_type *out,
                               size_t cap)
{
    size_t n = 0;
    int saw_rrsig = 0;
    int saw_nsec = 0;
    if (!listed && nlisted > 0)
        return 0;
    for (size_t i = 0; i < nlisted && n < cap; i++) {
        if (listed[i] == qtype)
            continue;
        if (listed[i] == LDNS_RR_TYPE_RRSIG)
            saw_rrsig = 1;
        if (listed[i] == LDNS_RR_TYPE_NSEC)
            saw_nsec = 1;
        out[n++] = listed[i];
    }
    if (!saw_rrsig && n < cap)
        out[n++] = LDNS_RR_TYPE_RRSIG;
    if (!saw_nsec && n < cap)
        out[n++] = LDNS_RR_TYPE_NSEC;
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
