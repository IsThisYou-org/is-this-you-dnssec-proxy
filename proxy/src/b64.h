#ifndef ITY_B64_H
#define ITY_B64_H

#include <stddef.h>
#include <stdint.h>

/* Standard base64 with padding. *out is malloc'd. */
int ity_b64_decode(const char *text, uint8_t **out, size_t *out_length);

#endif
