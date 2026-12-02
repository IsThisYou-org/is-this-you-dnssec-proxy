#include "ity.h"

#include <string.h>
#include <time.h>

static pthread_mutex_t g_sign_mu = PTHREAD_MUTEX_INITIALIZER;

static void normalise_ttl(ldns_rr_list *rrset)
{
    size_t count = ldns_rr_list_rr_count(rrset);
    if (count == 0)
        return;
    uint32_t minimum = UINT32_MAX;
    for (size_t i = 0; i < count; i++) {
        uint32_t ttl = ldns_rr_ttl(ldns_rr_list_rr(rrset, i));
        if (ttl < minimum)
            minimum = ttl;
    }
    for (size_t i = 0; i < count; i++)
        ldns_rr_set_ttl(ldns_rr_list_rr(rrset, i), minimum);
}

static int better_zsk(const ity_key *candidate, const ity_key *current)
{
    if (!current)
        return 1;
    if (candidate->activated != current->activated)
        return candidate->activated > current->activated;
    return candidate->tag > current->tag;
}

ldns_rr_list *ity_sign(ity_zone *zone, ldns_rr_list *rrset, int use_ksk)
{
    if (!zone || !rrset || ldns_rr_list_rr_count(rrset) == 0)
        return NULL;
    normalise_ttl(rrset);

    pthread_mutex_lock(&g_sign_mu);
    time_t now = time(NULL);
    uint32_t inception = now > (time_t)ITY_INCEPTION_SKEW ? (uint32_t)now - ITY_INCEPTION_SKEW : 1;
    uint32_t expiration = inception + zone->rrsig_validity;

    ldns_key_list *keys = ldns_key_list_new();
    const ity_key *chosen_zsk = NULL;
    int nkeys = 0;
    if (!keys) {
        pthread_mutex_unlock(&g_sign_mu);
        return NULL;
    }
    for (int i = 0; i < zone->nkeys; i++) {
        ity_key *key = &zone->keys[i];
        if (!key->active || !key->key)
            continue;
        if (use_ksk) {
            if (!key->ksk)
                continue;
            ldns_key_set_inception(key->key, inception);
            ldns_key_set_expiration(key->key, expiration);
            ldns_key_list_push_key(keys, key->key);
            nkeys++;
        } else if (!key->ksk && better_zsk(key, chosen_zsk)) {
            chosen_zsk = key;
        }
    }
    if (!use_ksk && chosen_zsk) {
        ldns_key_set_inception(chosen_zsk->key, inception);
        ldns_key_set_expiration(chosen_zsk->key, expiration);
        ldns_key_list_push_key(keys, chosen_zsk->key);
        nkeys++;
    }
    ldns_rr_list *sigs = NULL;
    if (nkeys > 0 && (use_ksk || chosen_zsk))
        sigs = ldns_sign_public(rrset, keys);
    /* Drop our references without freeing the keys. ldns_key_list_pop_key
     * reallocates the backing array to zero and can free it, so do not pop.
     */
    ldns_key_list_set_key_count(keys, 0);
    ldns_key_list_free(keys);
    pthread_mutex_unlock(&g_sign_mu);
    return sigs;
}
