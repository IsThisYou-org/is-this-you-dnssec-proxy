#ifndef ITY_RTT_H
#define ITY_RTT_H

#include <stdint.h>

/* Fixed upstream tuning. These values are not configuration.
 *
 * Successful samples update a Jacobson smoothed round-trip time: the
 * smoothed value moves by one eighth of the error, and the variance by
 * one quarter. The first sample is stored as-is. The query timeout is
 * the smoothed time plus four times the variance, clamped to 50 ms .. 1 s,
 * and it doubles after a timeout or an error.
 *
 * Selection uses the smoothed time. After a failure the selection value
 * is raised so the next query prefers another server; the next success
 * puts it back to the smoothed time. Servers within half of the fastest
 * smoothed time, or within 1 ms when that half is smaller, are treated
 * as equal and one of them is picked at random.
 *
 * Until the first sample a server is treated as 100 ms, so unmeasured
 * servers share queries. A health check asks every server for the zone
 * SOA every 30 seconds and waits up to 1 second.
 *
 * TCP to an upstream, used when a UDP answer has the TC bit, waits three
 * times the UDP timeout for that server, at least 200 ms and at most 1 s.
 */

#define ITY_RTT_INITIAL_US 100000
#define ITY_RTT_BAND_NUM 1
#define ITY_RTT_BAND_DEN 2
#define ITY_RTT_BAND_FLOOR_US 1000
#define ITY_RTO_MIN_US 50000
#define ITY_RTO_MAX_US 1000000
#define ITY_HEALTH_INTERVAL_S 30
#define ITY_HEALTH_TIMEOUT_MS 1000
#define ITY_TCP_TIMEOUT_NUM 3
#define ITY_TCP_TIMEOUT_FLOOR_MS 200

typedef struct {
    int known;
    int srtt_us;
    int rttvar_us;
    int rto_us;
    int select_us;
} ity_rtt;

typedef struct {
    int eligible;
    int select_us;
} ity_choice;

void ity_rtt_init(ity_rtt *rtt);
void ity_rtt_success(ity_rtt *rtt, int sample_us);
void ity_rtt_failure(ity_rtt *rtt);
int ity_rtt_timeout_ms(const ity_rtt *rtt);

/* RFC 1982. Returns 1 when left is newer, -1 when left is older, and 0
 * when they are equal. A distance of exactly 2^31 is undefined in the
 * RFC and is reported as 0 so neither serial is treated as behind.
 */
int ity_serial_cmp(uint32_t left, uint32_t right);
int ity_serial_behind(uint32_t serial, uint32_t newest);

/* Newest serial among the entries with have[i] set. Returns 0, or -1
 * when none are set.
 */
int ity_serial_best(const uint32_t *serials, const int *have, int n, uint32_t *best);

/* Index of the chosen server, or -1 when none are eligible. rng picks
 * uniformly inside the band around the fastest eligible server.
 */
int ity_rtt_select(const ity_choice *choices, int n, uint32_t rng);

#endif
