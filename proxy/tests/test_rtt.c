#include "rtt.h"

#include <stdio.h>

static int g_failed;

static void check(int condition, const char *message)
{
    if (condition)
        return;
    fprintf(stderr, "fail: %s\n", message);
    g_failed = 1;
}

static void check_serials(void)
{
    uint32_t serials[3];
    int have[3];
    uint32_t best = 0;

    check(ity_serial_cmp(1, 1) == 0, "equal serials compare equal");
    check(ity_serial_cmp(2, 1) > 0, "2 is newer than 1");
    check(ity_serial_cmp(1, 2) < 0, "1 is older than 2");
    check(ity_serial_cmp(0, 0xffffffffu) > 0, "0 follows the top of the space");
    check(ity_serial_cmp(0xffffffffu, 0) < 0, "the top of the space precedes 0");
    check(ity_serial_cmp(0, 0x80000000u) == 0, "a distance of 2^31 is unordered");
    check(!ity_serial_behind(0, 0x80000000u), "an unordered serial is not behind");

    serials[0] = 0xfffffff0u;
    serials[1] = 0x10u;
    serials[2] = 5u;
    have[0] = 1;
    have[1] = 1;
    have[2] = 0;
    check(ity_serial_best(serials, have, 3, &best) == 0, "a newest serial exists");
    check(best == 0x10u, "the wrapped serial is the newest");
    check(ity_serial_behind(0xfffffff0u, best), "the pre-wrap serial is behind");
    check(!ity_serial_behind(0x10u, best), "the newest serial is not behind");
    have[0] = 0;
    have[1] = 0;
    check(ity_serial_best(serials, have, 3, &best) != 0, "no held serial has a newest");
}

static void check_smoothing(void)
{
    ity_rtt rtt;

    ity_rtt_init(&rtt);
    check(rtt.select_us == ITY_RTT_INITIAL_US, "unmeasured selection is the initial value");
    check(rtt.rto_us == ITY_RTT_INITIAL_US, "unmeasured timeout is the initial value");
    check(ity_rtt_timeout_ms(&rtt) == ITY_RTT_INITIAL_US / 1000, "initial timeout in milliseconds");

    ity_rtt_success(&rtt, 8000);
    check(rtt.srtt_us == 8000, "the first sample is stored as-is");
    check(rtt.rttvar_us == 4000, "the first variance is half the sample");
    check(rtt.select_us == 8000, "selection follows the first sample");
    check(rtt.rto_us == ITY_RTO_MIN_US, "a fast server uses the timeout floor");

    ity_rtt_success(&rtt, 16000);
    check(rtt.srtt_us == 9000, "the smoothed time moves by one eighth");
    check(rtt.rttvar_us == 5000, "the variance moves by one quarter");

    ity_rtt_failure(&rtt);
    check(rtt.srtt_us == 9000, "a failure leaves the smoothed time");
    check(rtt.rto_us == ITY_RTO_MIN_US * 2, "a failure doubles the timeout");
    check(rtt.select_us == ITY_RTO_MIN_US * 2, "a failure raises selection to the new timeout");

    ity_rtt_success(&rtt, 16000);
    check(rtt.srtt_us == 9875, "the next sample keeps smoothing");
    check(rtt.select_us == rtt.srtt_us, "a success puts selection back on the smoothed time");

    for (int i = 0; i < 30; i++)
        ity_rtt_failure(&rtt);
    check(rtt.rto_us == ITY_RTO_MAX_US, "the timeout stops at the cap");
    check(rtt.select_us == ITY_RTO_MAX_US, "selection stops at the cap");
}

static void check_selection(void)
{
    ity_choice choices[3];
    int seen_fast = 0;
    int seen_near = 0;

    choices[0].eligible = 1;
    choices[0].select_us = 1000;
    choices[1].eligible = 1;
    choices[1].select_us = 50000;
    choices[2].eligible = 1;
    choices[2].select_us = 1800;
    check(ity_rtt_select(choices, 3, 0) == 0, "rng 0 picks the first server in the band");
    check(ity_rtt_select(choices, 3, 1) == 2, "rng 1 picks the other server in the band");
    for (uint32_t rng = 0; rng < 20; rng++) {
        int got = ity_rtt_select(choices, 3, rng);
        check(got == 0 || got == 2, "a server outside the band is not chosen");
        if (got == 0)
            seen_fast = 1;
        if (got == 2)
            seen_near = 1;
    }
    check(seen_fast && seen_near, "both servers in the band are reachable");

    choices[0].eligible = 0;
    check(ity_rtt_select(choices, 3, 0) == 2, "an ineligible fast server is skipped");
    choices[2].eligible = 0;
    check(ity_rtt_select(choices, 3, 0) == 1, "the only eligible server is chosen");
    choices[1].eligible = 0;
    check(ity_rtt_select(choices, 3, 0) == -1, "no eligible server yields no choice");
    check(ity_rtt_select(NULL, 3, 0) == -1, "a missing table yields no choice");
    check(ity_rtt_select(choices, 0, 0) == -1, "an empty table yields no choice");
}

int main(void)
{
    check_serials();
    check_smoothing();
    check_selection();
    if (g_failed)
        return 1;
    return 0;
}
