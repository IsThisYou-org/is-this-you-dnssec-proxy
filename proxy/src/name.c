#include "name.h"

#include <string.h>

int ity_dname_successor(const uint8_t *name, size_t length, uint8_t *out, size_t *out_length)
{
    if (!name || length < 1 || length > 255 || name[length - 1] != 0)
        return -1;
    if (length + 2 > 255)
        return -1;
    out[0] = 1;
    out[1] = 0x00;
    memcpy(out + 2, name, length);
    *out_length = length + 2;
    return 0;
}

int ity_dname_append_zero(const uint8_t *name, size_t length, uint8_t *out, size_t *out_length)
{
    if (!name || length < 2 || length > 255 || name[length - 1] != 0)
        return -1;
    unsigned label = name[0];
    if (label == 0 || label > 62)
        return -1;
    if ((size_t)label + 1 >= length)
        return -1;
    if (length + 1 > 255)
        return -1;
    out[0] = (uint8_t)(label + 1);
    memcpy(out + 1, name + 1, label);
    out[1 + label] = 0x00;
    memcpy(out + 2 + label, name + 1 + label, length - 1 - label);
    *out_length = length + 1;
    return 0;
}
