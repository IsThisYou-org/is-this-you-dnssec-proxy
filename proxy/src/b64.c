#include "b64.h"

#include <stdlib.h>
#include <string.h>

static int value_of(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

int ity_b64_decode(const char *text, uint8_t **out, size_t *out_length)
{
    size_t length = strlen(text);
    if (length == 0 || length % 4 != 0)
        return -1;
    size_t cap = length / 4 * 3;
    uint8_t *buf = malloc(cap + 1);
    if (!buf)
        return -1;
    size_t n = 0;
    for (size_t i = 0; i < length; i += 4) {
        int v[4];
        int pad = 0;
        for (int k = 0; k < 4; k++) {
            char c = text[i + (size_t)k];
            if (c == '=') {
                v[k] = 0;
                pad++;
            } else {
                if (pad)
                    goto bad;
                v[k] = value_of(c);
                if (v[k] < 0)
                    goto bad;
            }
        }
        if (pad > 2)
            goto bad;
        buf[n++] = (uint8_t)((v[0] << 2) | (v[1] >> 4));
        if (pad < 2)
            buf[n++] = (uint8_t)(((v[1] & 0x0f) << 4) | (v[2] >> 2));
        if (pad < 1)
            buf[n++] = (uint8_t)(((v[2] & 0x03) << 6) | v[3]);
    }
    *out = buf;
    *out_length = n;
    return 0;
bad:
    free(buf);
    return -1;
}
