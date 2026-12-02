#include "name.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void expect(int cond, const char *message)
{
    if (!cond) {
        fprintf(stderr, "fail: %s\n", message);
        failures++;
    }
}

int main(void)
{
    /* a.example.com. */
    const uint8_t name[] = {1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
    uint8_t out[256];
    size_t outlen = 0;
    expect(ity_dname_successor(name, sizeof name, out, &outlen) == 0, "successor");
    expect(outlen == sizeof name + 2, "successor length");
    expect(out[0] == 1 && out[1] == 0, "leading zero label");
    expect(memcmp(out + 2, name, sizeof name) == 0, "successor tail");

    /* sub.example.com. -> sub\000.example.com. */
    const uint8_t sub[] = {3, 's', 'u', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
    expect(ity_dname_append_zero(sub, sizeof sub, out, &outlen) == 0, "append");
    expect(out[0] == 4 && out[1] == 's' && out[2] == 'u' && out[3] == 'b' && out[4] == 0, "grown label");
    expect(outlen == sizeof sub + 1, "append length");
    uint8_t long_label[66];
    memset(long_label, 1, sizeof long_label);
    long_label[0] = 63;
    long_label[65] = 0;
    expect(ity_dname_append_zero(long_label, sizeof long_label, out, &outlen) != 0, "label too long");
    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    return 0;
}
