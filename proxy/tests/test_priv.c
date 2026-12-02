#include "ity.h"

#include <stdio.h>
#include <unistd.h>

int main(void)
{
    uid_t before;
    if (geteuid() == 0) {
        fprintf(stderr, "skip: this test is the non-root path\n");
        return 0;
    }
    before = geteuid();
    if (ity_drop_privileges("ity") != 0)
        return 1;
    if (geteuid() != before)
        return 1;
    return 0;
}
