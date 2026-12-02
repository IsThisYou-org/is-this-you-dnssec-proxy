#include "ity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The token file is read once. A trailing newline is ignored so a normal
 * secret file works. The contents are not logged.
 */
int ity_token_load(const char *path, char **token_out)
{
    FILE *file = fopen(path, "r");
    char buf[512];
    size_t n;
    int io_error;
    char *token;

    if (!path || !token_out)
        return -1;
    if (!file)
        return -1;
    n = fread(buf, 1, sizeof buf - 1, file);
    io_error = ferror(file);
    if (!io_error && n == sizeof buf - 1) {
        char extra;
        if (fread(&extra, 1, 1, file) == 1)
            io_error = 1;
    }
    fclose(file);
    if (io_error || n == 0) {
        explicit_bzero(buf, sizeof buf);
        return -1;
    }
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '\t'))
        n--;
    if (n == 0) {
        explicit_bzero(buf, sizeof buf);
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x21 || c > 0x7e) {
            explicit_bzero(buf, sizeof buf);
            return -1;
        }
    }
    token = malloc(n + 1);
    if (!token) {
        explicit_bzero(buf, sizeof buf);
        return -1;
    }
    memcpy(token, buf, n);
    token[n] = '\0';
    explicit_bzero(buf, sizeof buf);
    *token_out = token;
    return 0;
}
