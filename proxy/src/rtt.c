#include "rtt.h"

#include <limits.h>
#include <string.h>

void ity_rtt_init(ity_rtt *rtt)
{
    memset(rtt, 0, sizeof *rtt);
    rtt->rto_us = ITY_RTT_INITIAL_US;
    rtt->select_us = ITY_RTT_INITIAL_US;
}

static int clamp_rto(long rto)
{
    if (rto < ITY_RTO_MIN_US)
        rto = ITY_RTO_MIN_US;
    if (rto > ITY_RTO_MAX_US)
        rto = ITY_RTO_MAX_US;
    return (int)rto;
}

void ity_rtt_success(ity_rtt *rtt, int sample_us)
{
    int delta;
    long rto;
    if (sample_us < 1)
        sample_us = 1;
    if (sample_us > ITY_RTO_MAX_US)
        sample_us = ITY_RTO_MAX_US;
    if (!rtt->known) {
        rtt->srtt_us = sample_us;
        rtt->rttvar_us = sample_us / 2;
        rtt->known = 1;
    } else {
        delta = sample_us - rtt->srtt_us;
        rtt->srtt_us += delta / 8;
        if (delta < 0)
            delta = -delta;
        rtt->rttvar_us += (delta - rtt->rttvar_us) / 4;
    }
    if (rtt->srtt_us < 1)
        rtt->srtt_us = 1;
    if (rtt->rttvar_us < 0)
        rtt->rttvar_us = 0;
    rto = (long)rtt->srtt_us + 4L * (long)rtt->rttvar_us;
    rtt->rto_us = clamp_rto(rto);
    rtt->select_us = rtt->srtt_us;
}

void ity_rtt_failure(ity_rtt *rtt)
{
    long rto = (long)rtt->rto_us * 2;
    long select;
    rtt->rto_us = clamp_rto(rto);
    select = (long)rtt->select_us * 4;
    if (select < rtt->rto_us)
        select = rtt->rto_us;
    if (select > ITY_RTO_MAX_US)
        select = ITY_RTO_MAX_US;
    if (select < 1)
        select = 1;
    rtt->select_us = (int)select;
}

int ity_rtt_timeout_ms(const ity_rtt *rtt)
{
    int ms = rtt->rto_us / 1000;
    if (ms < ITY_RTO_MIN_US / 1000)
        ms = ITY_RTO_MIN_US / 1000;
    if (ms > ITY_RTO_MAX_US / 1000)
        ms = ITY_RTO_MAX_US / 1000;
    if (ms < 1)
        ms = 1;
    return ms;
}

int ity_serial_cmp(uint32_t left, uint32_t right)
{
    uint32_t distance;
    if (left == right)
        return 0;
    distance = left - right;
    if (distance == 0x80000000u)
        return 0;
    if (distance < 0x80000000u)
        return 1;
    return -1;
}

int ity_serial_behind(uint32_t serial, uint32_t newest)
{
    return ity_serial_cmp(serial, newest) < 0;
}

int ity_serial_best(const uint32_t *serials, const int *have, int n, uint32_t *best)
{
    int found = 0;
    uint32_t newest = 0;
    if (!serials || !have || !best || n <= 0)
        return -1;
    for (int i = 0; i < n; i++) {
        if (!have[i])
            continue;
        if (!found || ity_serial_cmp(serials[i], newest) > 0) {
            newest = serials[i];
            found = 1;
        }
    }
    if (!found)
        return -1;
    *best = newest;
    return 0;
}

int ity_rtt_select(const ity_choice *choices, int n, uint32_t rng)
{
    int best = -1;
    int extra;
    int limit;
    int count = 0;
    int slot;
    if (!choices || n <= 0)
        return -1;
    for (int i = 0; i < n; i++) {
        if (!choices[i].eligible)
            continue;
        if (best < 0 || choices[i].select_us < best)
            best = choices[i].select_us;
    }
    if (best < 0)
        return -1;
    extra = (int)((long)best * ITY_RTT_BAND_NUM / ITY_RTT_BAND_DEN);
    if (extra < ITY_RTT_BAND_FLOOR_US)
        extra = ITY_RTT_BAND_FLOOR_US;
    limit = best > INT_MAX - extra ? INT_MAX : best + extra;
    for (int i = 0; i < n; i++) {
        if (choices[i].eligible && choices[i].select_us <= limit)
            count++;
    }
    if (count == 0)
        return -1;
    slot = (int)(rng % (uint32_t)count);
    for (int i = 0; i < n; i++) {
        if (!choices[i].eligible || choices[i].select_us > limit)
            continue;
        if (slot == 0)
            return i;
        slot--;
    }
    return -1;
}
