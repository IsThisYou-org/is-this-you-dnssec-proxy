#include "ity.h"

#include "name.h"

#include <stdlib.h>
#include <string.h>
#include <syslog.h>

static int dnssec_type(ldns_rr_type type)
{
    return type == LDNS_RR_TYPE_RRSIG || type == LDNS_RR_TYPE_NSEC || type == LDNS_RR_TYPE_NSEC3 ||
           type == LDNS_RR_TYPE_NSEC3PARAM || type == LDNS_RR_TYPE_DNSKEY;
}

static int meta_qtype(ldns_rr_type type)
{
    return type == LDNS_RR_TYPE_OPT || type == (ldns_rr_type)ITY_NXNAME || type == LDNS_RR_TYPE_TKEY ||
           type == LDNS_RR_TYPE_TSIG || type == LDNS_RR_TYPE_MAILA || type == LDNS_RR_TYPE_MAILB;
}

static int refused_qtype(ldns_rr_type type)
{
    return type == LDNS_RR_TYPE_ANY || type == LDNS_RR_TYPE_AXFR || type == LDNS_RR_TYPE_IXFR ||
           type == LDNS_RR_TYPE_RRSIG || type == LDNS_RR_TYPE_NSEC || type == LDNS_RR_TYPE_NSEC3 ||
           type == LDNS_RR_TYPE_NSEC3PARAM;
}

static uint32_t clamp_ttl(uint32_t ttl, uint32_t min_ttl, uint32_t max_ttl)
{
    if (ttl > max_ttl)
        ttl = max_ttl;
    if (ttl < min_ttl)
        ttl = min_ttl;
    return ttl;
}

static void clamp_rr(ldns_rr *rr, uint32_t min_ttl, uint32_t max_ttl)
{
    ldns_rr_set_ttl(rr, clamp_ttl(ldns_rr_ttl(rr), min_ttl, max_ttl));
    if (ldns_rr_get_type(rr) != LDNS_RR_TYPE_SOA || ldns_rr_rd_count(rr) < 7)
        return;
    uint32_t minimum = ldns_rdf2native_int32(ldns_rr_rdf(rr, 6));
    uint32_t clamped = clamp_ttl(minimum, min_ttl, max_ttl);
    if (clamped == minimum)
        return;
    ldns_rdf *replacement = ldns_native2rdf_int32(LDNS_RDF_TYPE_INT32, clamped);
    ldns_rdf *previous = ldns_rr_set_rdf(rr, replacement, 6);
    ldns_rdf_deep_free(previous);
}

static ity_zone *find_zone(ity_config *cfg, const ldns_rdf *qname)
{
    ity_zone *best = NULL;
    size_t best_len = 0;
    for (int i = 0; i < cfg->nzones; i++) {
        ity_zone *zone = &cfg->zones[i];
        if (ldns_dname_compare(qname, zone->apex) == 0 || ldns_dname_is_subdomain(qname, zone->apex)) {
            size_t len = ldns_rdf_size(zone->apex);
            if (len >= best_len) {
                best = zone;
                best_len = len;
            }
        }
    }
    return best;
}

static ldns_pkt *base_reply(const ldns_pkt *query, int rcode, int aa)
{
    ldns_pkt *reply = ldns_pkt_new();
    ldns_rr *question = ldns_rr_list_rr(ldns_pkt_question(query), 0);
    if (!reply || !question)
        return reply;
    ldns_pkt_set_id(reply, ldns_pkt_id(query));
    ldns_pkt_set_qr(reply, true);
    ldns_pkt_set_opcode(reply, LDNS_PACKET_QUERY);
    ldns_pkt_set_aa(reply, aa);
    ldns_pkt_set_rd(reply, ldns_pkt_rd(query));
    ldns_pkt_set_ra(reply, false);
    ldns_pkt_set_ad(reply, false);
    ldns_pkt_set_cd(reply, ldns_pkt_cd(query));
    ldns_pkt_set_rcode(reply, rcode);
    ldns_pkt_push_rr(reply, LDNS_SECTION_QUESTION, ldns_rr_clone(question));
    return reply;
}

static void apply_edns(ldns_pkt *reply, int dobit, int co, const uint8_t *ede, size_t ede_len)
{
    ldns_pkt_set_edns_udp_size(reply, ITY_UDP_MAX);
    if (dobit)
        ldns_pkt_set_edns_do(reply, true);
    if (co)
        ldns_pkt_set_edns_unassigned(reply, ITY_CO_BIT);
    if (!ede || ede_len == 0)
        return;
    ldns_edns_option *option = ldns_edns_new_from_data((ldns_edns_option_code)15, ede_len, ede);
    ldns_edns_option_list *list = ldns_edns_option_list_new();
    if (!option || !list || !ldns_edns_option_list_push(list, option)) {
        ldns_edns_deep_free(option);
        ldns_edns_option_list_free(list);
        return;
    }
    ldns_pkt_set_edns_option_list(reply, list);
}

static size_t udp_limit(const ldns_pkt *query)
{
    if (!ldns_pkt_edns(query))
        return 512;
    unsigned size = ldns_pkt_edns_udp_size(query);
    if (size < 512)
        size = 512;
    if (size > ITY_UDP_MAX)
        size = ITY_UDP_MAX;
    return size;
}

static ldns_rr_list *section_list(ldns_pkt *reply, ldns_pkt_section section)
{
    if (section == LDNS_SECTION_ANSWER)
        return ldns_pkt_answer(reply);
    if (section == LDNS_SECTION_AUTHORITY)
        return ldns_pkt_authority(reply);
    return ldns_pkt_additional(reply);
}

/* ldns keeps section counts apart from the record lists, and the wire
 * writer trusts the counts. Dropping a record has to update them. The
 * EDNS OPT is not in the additional list; the writer adds it and counts it.
 */
static void sync_section_counts(ldns_pkt *reply)
{
    ldns_rr_list *answers = ldns_pkt_answer(reply);
    ldns_rr_list *authority = ldns_pkt_authority(reply);
    ldns_rr_list *additional = ldns_pkt_additional(reply);
    ldns_pkt_set_ancount(reply, answers ? (uint16_t)ldns_rr_list_rr_count(answers) : 0);
    ldns_pkt_set_nscount(reply, authority ? (uint16_t)ldns_rr_list_rr_count(authority) : 0);
    ldns_pkt_set_arcount(reply, additional ? (uint16_t)ldns_rr_list_rr_count(additional) : 0);
}

static int render(ldns_pkt *reply, uint8_t **wire, size_t *wirelen)
{
    *wire = NULL;
    *wirelen = 0;
    sync_section_counts(reply);
    if (ldns_pkt2wire(wire, reply, wirelen) != LDNS_STATUS_OK) {
        free(*wire);
        *wire = NULL;
        *wirelen = 0;
        return -1;
    }
    return 0;
}

static int drop_last(ldns_pkt *reply, ldns_pkt_section section)
{
    ldns_rr_list *list = section_list(reply, section);
    ldns_rr *rr;
    if (!list || ldns_rr_list_rr_count(list) == 0)
        return 0;
    rr = ldns_rr_list_pop_rr(list);
    ldns_rr_free(rr);
    return 1;
}

/* Drop whole records from the end of additional, then authority, then
 * the answer, until the message fits. The question, rcode, and EDNS OPT
 * stay. TC is set because a record was removed.
 */
static int truncate_reply(ldns_pkt *reply, size_t limit, uint8_t **wire, size_t *wirelen)
{
    ldns_pkt_section order[3] = {LDNS_SECTION_ADDITIONAL, LDNS_SECTION_AUTHORITY, LDNS_SECTION_ANSWER};
    ldns_pkt_set_tc(reply, true);
    for (int s = 0; s < 3; s++) {
        while (drop_last(reply, order[s])) {
            if (render(reply, wire, wirelen) != 0)
                return -1;
            if (*wirelen <= limit)
                return 0;
            free(*wire);
            *wire = NULL;
        }
    }
    if (render(reply, wire, wirelen) != 0)
        return -1;
    if (*wirelen > limit) {
        free(*wire);
        *wire = NULL;
        return -1;
    }
    return 0;
}

static int emit(const ldns_pkt *query, ldns_pkt *reply, int udp, uint8_t **out, size_t *outlen)
{
    uint8_t *wire = NULL;
    size_t wirelen = 0;
    size_t limit;
    if (!reply)
        return -1;
    limit = udp ? udp_limit(query) : 65535;
    if (render(reply, &wire, &wirelen) != 0) {
        ldns_pkt_free(reply);
        return -1;
    }
    if (udp && wirelen > limit) {
        free(wire);
        wire = NULL;
        wirelen = 0;
        if (truncate_reply(reply, limit, &wire, &wirelen) != 0) {
            ldns_pkt_free(reply);
            return -1;
        }
    }
    ldns_pkt_free(reply);
    *out = wire;
    *outlen = wirelen;
    return 0;
}

static int simple(const ldns_pkt *query, int rcode, int aa, int udp, const uint8_t *ede, size_t ede_len, uint8_t **out,
                  size_t *outlen)
{
    int dobit = ldns_pkt_edns(query) && ldns_pkt_edns_do(query);
    ldns_pkt *reply = base_reply(query, rcode, aa);
    if (!reply)
        return -1;
    if (ede || ldns_pkt_edns(query))
        apply_edns(reply, dobit, 0, ede, ede_len);
    return emit(query, reply, udp, out, outlen);
}

static int push_signed(ity_zone *zone, ldns_pkt *reply, ldns_pkt_section section, ldns_rr_list *owned, int use_ksk)
{
    ldns_rr_list *sigs = ity_sign(zone, owned, use_ksk);
    if (!sigs) {
        ldns_rr_list_deep_free(owned);
        return -1;
    }
    for (size_t i = 0; i < ldns_rr_list_rr_count(owned); i++)
        ldns_pkt_push_rr(reply, section, ldns_rr_list_rr(owned, i));
    ldns_rr_list_free(owned);
    for (size_t i = 0; i < ldns_rr_list_rr_count(sigs); i++)
        ldns_pkt_push_rr(reply, section, ldns_rr_list_rr(sigs, i));
    ldns_rr_list_free(sigs);
    return 0;
}

/* Hand the records to the packet without an RRSIG. Delegation NS uses this:
 * RFC 4035 says the NS set at a zone cut is not signed.
 */
static int push_rrs(ldns_pkt *reply, ldns_pkt_section section, ldns_rr_list *owned)
{
    if (!owned)
        return -1;
    for (size_t i = 0; i < ldns_rr_list_rr_count(owned); i++)
        ldns_pkt_push_rr(reply, section, ldns_rr_list_rr(owned, i));
    ldns_rr_list_free(owned);
    return 0;
}

static ldns_rr_list *collect(ldns_pkt *src, ldns_pkt_section section, uint32_t min_ttl, uint32_t max_ttl,
                             int skip_dnssec)
{
    ldns_rr_list *section_list = NULL;
    if (section == LDNS_SECTION_ANSWER)
        section_list = ldns_pkt_answer(src);
    else if (section == LDNS_SECTION_AUTHORITY)
        section_list = ldns_pkt_authority(src);
    else
        section_list = ldns_pkt_additional(src);
    ldns_rr_list *out = ldns_rr_list_new();
    if (!out)
        return NULL;
    for (size_t i = 0; section_list && i < ldns_rr_list_rr_count(section_list); i++) {
        ldns_rr *rr = ldns_rr_list_rr(section_list, i);
        ldns_rr_type type = ldns_rr_get_type(rr);
        if (type == LDNS_RR_TYPE_OPT)
            continue;
        if (skip_dnssec && dnssec_type(type))
            continue;
        ldns_rr *clone = ldns_rr_clone(rr);
        if (!clone)
            continue;
        clamp_rr(clone, min_ttl, max_ttl);
        ldns_rr_list_push_rr(out, clone);
    }
    return out;
}

static ldns_rr *find_soa(ldns_pkt *pkt, const ldns_rdf *apex)
{
    ldns_pkt_section sections[3] = {LDNS_SECTION_AUTHORITY, LDNS_SECTION_ANSWER, LDNS_SECTION_ADDITIONAL};
    for (int s = 0; s < 3; s++) {
        ldns_rr_list *list = NULL;
        if (sections[s] == LDNS_SECTION_ANSWER)
            list = ldns_pkt_answer(pkt);
        else if (sections[s] == LDNS_SECTION_AUTHORITY)
            list = ldns_pkt_authority(pkt);
        else
            list = ldns_pkt_additional(pkt);
        for (size_t i = 0; list && i < ldns_rr_list_rr_count(list); i++) {
            ldns_rr *rr = ldns_rr_list_rr(list, i);
            if (ldns_rr_get_type(rr) == LDNS_RR_TYPE_SOA && ldns_dname_compare(ldns_rr_owner(rr), apex) == 0)
                return rr;
        }
    }
    return NULL;
}

static ldns_rdf *name_from_wire(const uint8_t *wire, size_t len)
{
    if (len > 255)
        return NULL;
    return ldns_dname_new_frm_data((uint16_t)len, wire);
}

static int answer_dnskey(ity_zone *zone, const ldns_pkt *query, int udp, uint8_t **out, size_t *outlen)
{
    int dobit = ldns_pkt_edns(query) && ldns_pkt_edns_do(query);
    ldns_pkt *reply = base_reply(query, LDNS_RCODE_NOERROR, 1);
    ldns_rr_list *rrs = ldns_rr_list_new();
    if (!reply || !rrs || !zone->dnskeys) {
        ldns_pkt_free(reply);
        ldns_rr_list_free(rrs);
        return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
    }
    for (size_t i = 0; i < ldns_rr_list_rr_count(zone->dnskeys); i++)
        ldns_rr_list_push_rr(rrs, ldns_rr_clone(ldns_rr_list_rr(zone->dnskeys, i)));
    if (push_signed(zone, reply, LDNS_SECTION_ANSWER, rrs, 1) != 0) {
        ldns_pkt_free(reply);
        return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
    }
    if (ldns_pkt_edns(query))
        apply_edns(reply, dobit, 0, NULL, 0);
    return emit(query, reply, udp, out, outlen);
}

static int answer_groups(ity_zone *zone, ldns_pkt *reply, ldns_pkt_section section, ldns_rr_list *rrs, int use_ksk)
{
    size_t count = ldns_rr_list_rr_count(rrs);
    unsigned char *used = calloc(count ? count : 1, 1);
    int rc = 0;
    if (!used) {
        ldns_rr_list_deep_free(rrs);
        return -1;
    }
    for (size_t i = 0; i < count; i++) {
        ldns_rr_list *group;
        if (used[i])
            continue;
        group = ldns_rr_list_new();
        for (size_t j = i; j < count; j++) {
            ldns_rr *left = ldns_rr_list_rr(rrs, i);
            ldns_rr *right = ldns_rr_list_rr(rrs, j);
            if (used[j])
                continue;
            if (ldns_rr_get_type(left) != ldns_rr_get_type(right) ||
                ldns_dname_compare(ldns_rr_owner(left), ldns_rr_owner(right)) != 0)
                continue;
            used[j] = 1;
            ldns_rr_list_push_rr(group, ldns_rr_clone(right));
        }
        if (push_signed(zone, reply, section, group, use_ksk) != 0) {
            rc = -1;
            break;
        }
    }
    free(used);
    ldns_rr_list_deep_free(rrs);
    return rc;
}

static int answer_negative(ity_zone *zone, const ldns_pkt *query, ldns_pkt *up, const ldns_rdf *qname, int nxdomain,
                           int dobit, int co, int udp, uint8_t **out, size_t *outlen)
{
    ldns_pkt *soa_pkt = NULL;
    ldns_rr *soa_src = up ? find_soa(up, zone->apex) : NULL;
    if (!soa_src) {
        soa_pkt = ity_upstream_query(zone, zone->apex, LDNS_RR_TYPE_SOA);
        if (soa_pkt)
            soa_src = find_soa(soa_pkt, zone->apex);
    }
    if (!soa_src) {
        ldns_pkt_free(soa_pkt);
        return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
    }
    int rcode = LDNS_RCODE_NOERROR;
    int set_co = 0;
    if (!dobit)
        rcode = nxdomain ? LDNS_RCODE_NXDOMAIN : LDNS_RCODE_NOERROR;
    else if (nxdomain && co) {
        rcode = LDNS_RCODE_NXDOMAIN;
        set_co = 1;
    }
    ldns_pkt *reply = base_reply(query, rcode, 1);
    ldns_rr_list *soa_set = ldns_rr_list_new();
    ldns_rr *soa = ldns_rr_clone(soa_src);
    ldns_pkt_free(soa_pkt);
    if (!reply || !soa_set || !soa) {
        ldns_pkt_free(reply);
        ldns_rr_list_free(soa_set);
        ldns_rr_free(soa);
        return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
    }
    clamp_rr(soa, zone->ttl_min, zone->ttl_max);
    uint32_t nsec_ttl = ldns_rr_ttl(soa);
    if (!dobit) {
        ldns_pkt_push_rr(reply, LDNS_SECTION_AUTHORITY, soa);
        ldns_rr_list_free(soa_set);
    } else {
        ldns_rr_list_push_rr(soa_set, soa);
        if (push_signed(zone, reply, LDNS_SECTION_AUTHORITY, soa_set, 0) != 0) {
            ldns_pkt_free(reply);
            return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
        }
        uint8_t nextwire[256];
        size_t nextlen = 0;
        if (ity_dname_successor(ldns_rdf_data(qname), ldns_rdf_size(qname), nextwire, &nextlen) != 0) {
            ldns_pkt_free(reply);
            return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
        }
        ldns_rdf *next = name_from_wire(nextwire, nextlen);
        ldns_rr_type types[1024];
        ldns_rr_type qtype = ldns_rr_get_type(ldns_rr_list_rr(ldns_pkt_question(query), 0));
        int at_apex = ldns_dname_compare(qname, zone->apex) == 0;
        size_t ntypes;
        if (nxdomain)
            ntypes = ity_nxname_types(types, 1024);
        else if (at_apex && zone->apex_types_set)
            ntypes = ity_listed_nodata_types(zone->apex_types, zone->n_apex_types, qtype, types, 1024);
        else if (!at_apex && zone->below_types_set)
            ntypes = ity_listed_nodata_types(zone->below_types, zone->n_below_types, qtype, types, 1024);
        else
            ntypes = ity_nodata_types(qtype, types, 1024);
        ldns_rr *nsec = ity_make_nsec(qname, next, nsec_ttl, types, ntypes);
        ldns_rdf_deep_free(next);
        ldns_rr_list *nsec_set = ldns_rr_list_new();
        if (!nsec || !nsec_set) {
            ldns_rr_free(nsec);
            ldns_rr_list_free(nsec_set);
            ldns_pkt_free(reply);
            return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
        }
        ldns_rr_list_push_rr(nsec_set, nsec);
        if (push_signed(zone, reply, LDNS_SECTION_AUTHORITY, nsec_set, 0) != 0) {
            ldns_pkt_free(reply);
            return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
        }
    }
    if (ldns_pkt_edns(query) || set_co)
        apply_edns(reply, dobit, set_co, NULL, 0);
    return emit(query, reply, udp, out, outlen);
}

static int in_bailiwick(const ldns_rdf *name, const ldns_rdf *apex)
{
    return ldns_dname_compare(name, apex) == 0 || ldns_dname_is_subdomain(name, apex);
}

static int answer_referral(ity_zone *zone, const ldns_pkt *query, ldns_pkt *up, const ldns_rdf *qname, int dobit,
                           int udp, uint8_t **out, size_t *outlen)
{
    const ldns_rdf *cut = NULL;
    size_t best = 0;
    ldns_rr_list *authority = ldns_pkt_authority(up);
    for (size_t i = 0; authority && i < ldns_rr_list_rr_count(authority); i++) {
        ldns_rr *rr = ldns_rr_list_rr(authority, i);
        const ldns_rdf *owner;
        if (ldns_rr_get_type(rr) != LDNS_RR_TYPE_NS)
            continue;
        owner = ldns_rr_owner(rr);
        if (ldns_dname_compare(owner, zone->apex) == 0 || !in_bailiwick(owner, zone->apex))
            continue;
        if (ldns_dname_compare(qname, owner) != 0 && !ldns_dname_is_subdomain(qname, owner))
            continue;
        if (ldns_rdf_size(owner) >= best) {
            cut = owner;
            best = ldns_rdf_size(owner);
        }
    }
    if (!cut)
        return -2;
    ldns_pkt *reply = base_reply(query, LDNS_RCODE_NOERROR, 0);
    ldns_rr_list *ns_set = ldns_rr_list_new();
    ldns_rr_list *ds_set = ldns_rr_list_new();
    if (!reply || !ns_set || !ds_set) {
        ldns_pkt_free(reply);
        ldns_rr_list_deep_free(ns_set);
        ldns_rr_list_deep_free(ds_set);
        return -1;
    }
    for (size_t i = 0; i < ldns_rr_list_rr_count(authority); i++) {
        ldns_rr *rr = ldns_rr_list_rr(authority, i);
        ldns_rr_type type = ldns_rr_get_type(rr);
        if (ldns_dname_compare(ldns_rr_owner(rr), cut) != 0)
            continue;
        if (type != LDNS_RR_TYPE_NS && type != LDNS_RR_TYPE_DS)
            continue;
        ldns_rr *clone = ldns_rr_clone(rr);
        clamp_rr(clone, zone->ttl_min, zone->ttl_max);
        ldns_rr_list_push_rr(type == LDNS_RR_TYPE_NS ? ns_set : ds_set, clone);
    }
    if (ldns_rr_list_rr_count(ns_set) == 0) {
        ldns_rr_list_deep_free(ns_set);
        ldns_rr_list_deep_free(ds_set);
        ldns_pkt_free(reply);
        return -1;
    }
    if (push_rrs(reply, LDNS_SECTION_AUTHORITY, ns_set) != 0) {
        ldns_rr_list_deep_free(ds_set);
        ldns_pkt_free(reply);
        return -1;
    }
    int has_ds = ldns_rr_list_rr_count(ds_set) > 0;
    if (has_ds) {
        if (push_signed(zone, reply, LDNS_SECTION_AUTHORITY, ds_set, 0) != 0) {
            ldns_pkt_free(reply);
            return -1;
        }
    } else {
        ldns_rr_list_deep_free(ds_set);
        if (dobit) {
            uint8_t nextwire[256];
            size_t nextlen = 0;
            if (ity_dname_append_zero(ldns_rdf_data(cut), ldns_rdf_size(cut), nextwire, &nextlen) != 0 &&
                ity_dname_successor(ldns_rdf_data(cut), ldns_rdf_size(cut), nextwire, &nextlen) != 0) {
                ldns_pkt_free(reply);
                return -1;
            }
            ldns_rdf *next = name_from_wire(nextwire, nextlen);
            ldns_rr_type types[4];
            size_t ntypes = ity_referral_types(types, 4);
            ldns_rr *nsec = ity_make_nsec(cut, next, zone->ttl_max, types, ntypes);
            ldns_rdf_deep_free(next);
            ldns_rr_list *nsec_set = ldns_rr_list_new();
            if (!nsec || !nsec_set) {
                ldns_rr_free(nsec);
                ldns_rr_list_free(nsec_set);
                ldns_pkt_free(reply);
                return -1;
            }
            ldns_rr_list_push_rr(nsec_set, nsec);
            if (push_signed(zone, reply, LDNS_SECTION_AUTHORITY, nsec_set, 0) != 0) {
                ldns_pkt_free(reply);
                return -1;
            }
        }
    }
    ldns_rr_list *extra = collect(up, LDNS_SECTION_ADDITIONAL, zone->ttl_min, zone->ttl_max, 1);
    for (size_t i = 0; extra && i < ldns_rr_list_rr_count(extra); i++)
        ldns_pkt_push_rr(reply, LDNS_SECTION_ADDITIONAL, ldns_rr_list_rr(extra, i));
    ldns_rr_list_free(extra);
    if (ldns_pkt_edns(query))
        apply_edns(reply, dobit, 0, NULL, 0);
    return emit(query, reply, udp, out, outlen);
}

static int answer_positive(ity_zone *zone, const ldns_pkt *query, ldns_pkt *up, int dobit, int udp, uint8_t **out,
                           size_t *outlen)
{
    ldns_pkt *reply = base_reply(query, LDNS_RCODE_NOERROR, 1);
    ldns_rr_list *answers = collect(up, LDNS_SECTION_ANSWER, zone->ttl_min, zone->ttl_max, 1);
    if (!reply || !answers) {
        ldns_pkt_free(reply);
        ldns_rr_list_deep_free(answers);
        return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
    }
    if (answer_groups(zone, reply, LDNS_SECTION_ANSWER, answers, 0) != 0) {
        ldns_pkt_free(reply);
        return simple(query, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
    }
    if (ldns_pkt_edns(query))
        apply_edns(reply, dobit, 0, NULL, 0);
    return emit(query, reply, udp, out, outlen);
}

static int answer_passthrough(ity_zone *zone, const ldns_pkt *query, ldns_pkt *up, int udp, uint8_t **out,
                              size_t *outlen)
{
    int dobit = ldns_pkt_edns(query) && ldns_pkt_edns_do(query);
    ldns_pkt *reply = base_reply(query, ldns_pkt_get_rcode(up), ldns_pkt_aa(up));
    ldns_pkt_section sections[3] = {LDNS_SECTION_ANSWER, LDNS_SECTION_AUTHORITY, LDNS_SECTION_ADDITIONAL};
    if (!reply)
        return -1;
    for (int s = 0; s < 3; s++) {
        ldns_rr_list *rrs = collect(up, sections[s], zone->ttl_min, zone->ttl_max, 1);
        for (size_t i = 0; rrs && i < ldns_rr_list_rr_count(rrs); i++)
            ldns_pkt_push_rr(reply, sections[s], ldns_rr_list_rr(rrs, i));
        ldns_rr_list_free(rrs);
    }
    if (ldns_pkt_edns(query))
        apply_edns(reply, dobit, 0, NULL, 0);
    return emit(query, reply, udp, out, outlen);
}

static int raw_formerr(const uint8_t *query, size_t query_length, uint8_t **out, size_t *outlen)
{
    if (query_length < 2)
        return -1;
    uint8_t *wire = calloc(1, 12);
    if (!wire)
        return -1;
    wire[0] = query[0];
    wire[1] = query[1];
    wire[2] = 0x80;
    wire[3] = LDNS_RCODE_FORMERR;
    *out = wire;
    *outlen = 12;
    return 0;
}

static int raw_servfail(const uint8_t *query, uint8_t **out, size_t *outlen)
{
    uint8_t *wire = calloc(1, 12);
    if (!wire)
        return -1;
    wire[0] = query[0];
    wire[1] = query[1];
    wire[2] = 0x84;
    wire[3] = LDNS_RCODE_SERVFAIL;
    *out = wire;
    *outlen = 12;
    return 0;
}

int ity_answer(ity_config *cfg, const uint8_t *query, size_t query_length, uint8_t **out, size_t *outlen, int udp)
{
    ldns_pkt *parsed = NULL;
    ldns_pkt *upstream = NULL;
    int rc;
    *out = NULL;
    *outlen = 0;
    if (!query || query_length < 12)
        return -1;
    if (!cfg)
        return raw_servfail(query, out, outlen);
    if (ldns_wire2pkt(&parsed, query, query_length) != LDNS_STATUS_OK)
        return raw_formerr(query, query_length, out, outlen);
    if (ldns_pkt_qr(parsed) || ldns_pkt_qdcount(parsed) != 1) {
        rc = simple(parsed, LDNS_RCODE_FORMERR, 0, udp, NULL, 0, out, outlen);
        ldns_pkt_free(parsed);
        return rc;
    }
    if (ldns_pkt_get_opcode(parsed) != LDNS_PACKET_QUERY) {
        rc = simple(parsed, LDNS_RCODE_REFUSED, 0, udp, NULL, 0, out, outlen);
        ldns_pkt_free(parsed);
        return rc;
    }
    ldns_rr *question = ldns_rr_list_rr(ldns_pkt_question(parsed), 0);
    ldns_rdf *qname = ldns_rr_owner(question);
    ldns_rr_type qtype = ldns_rr_get_type(question);
    ldns_rr_class qclass = ldns_rr_get_class(question);
    if (meta_qtype(qtype)) {
        uint8_t ede[2] = {0x00, (uint8_t)ITY_EDE_INVALID_QUERY};
        rc = simple(parsed, LDNS_RCODE_FORMERR, 0, udp, ede, sizeof ede, out, outlen);
        ldns_pkt_free(parsed);
        return rc;
    }
    if (refused_qtype(qtype)) {
        rc = simple(parsed, LDNS_RCODE_REFUSED, 0, udp, NULL, 0, out, outlen);
        ldns_pkt_free(parsed);
        return rc;
    }
    ity_zone *zone = find_zone(cfg, qname);
    if (!zone || qclass != LDNS_RR_CLASS_IN) {
        rc = simple(parsed, LDNS_RCODE_REFUSED, 0, udp, NULL, 0, out, outlen);
        ldns_pkt_free(parsed);
        return rc;
    }
    int dobit = ldns_pkt_edns(parsed) && ldns_pkt_edns_do(parsed);
    int co = dobit && (ldns_pkt_edns_z(parsed) & ITY_CO_BIT) != 0;
    if (qtype == LDNS_RR_TYPE_DNSKEY && ldns_dname_compare(qname, zone->apex) == 0) {
        rc = answer_dnskey(zone, parsed, udp, out, outlen);
        ldns_pkt_free(parsed);
        return rc;
    }
    upstream = ity_upstream_query(zone, qname, qtype);
    if (!upstream) {
        rc = simple(parsed, LDNS_RCODE_SERVFAIL, 1, udp, NULL, 0, out, outlen);
        ldns_pkt_free(parsed);
        return rc;
    }
    ldns_pkt_rcode rcode = ldns_pkt_get_rcode(upstream);
    if (rcode == LDNS_RCODE_NXDOMAIN) {
        rc = answer_negative(zone, parsed, upstream, qname, 1, dobit, co, udp, out, outlen);
    } else if (rcode != LDNS_RCODE_NOERROR) {
        rc = answer_passthrough(zone, parsed, upstream, udp, out, outlen);
    } else if (!ldns_pkt_aa(upstream)) {
        rc = answer_referral(zone, parsed, upstream, qname, dobit, udp, out, outlen);
        if (rc == -2)
            rc = answer_passthrough(zone, parsed, upstream, udp, out, outlen);
        else if (rc < 0)
            rc = simple(parsed, LDNS_RCODE_SERVFAIL, 0, udp, NULL, 0, out, outlen);
    } else {
        ldns_rr_list *answers = collect(upstream, LDNS_SECTION_ANSWER, zone->ttl_min, zone->ttl_max, 1);
        int empty = !answers || ldns_rr_list_rr_count(answers) == 0;
        ldns_rr_list_deep_free(answers);
        if (empty)
            rc = answer_negative(zone, parsed, upstream, qname, 0, dobit, co, udp, out, outlen);
        else
            rc = answer_positive(zone, parsed, upstream, dobit, udp, out, outlen);
    }
    ldns_pkt_free(upstream);
    ldns_pkt_free(parsed);
    return rc;
}

