#ifndef ITY_NAME_H
#define ITY_NAME_H

#include <stddef.h>
#include <stdint.h>

/* RFC 9824 immediate lexicographic successor: a new leftmost label of one zero octet. */
int ity_dname_successor(const uint8_t *name, size_t length, uint8_t *out, size_t *out_length);

/* RFC 9824 unsigned-referral next name: append a zero octet to the first label. */
int ity_dname_append_zero(const uint8_t *name, size_t length, uint8_t *out, size_t *out_length);

#endif
