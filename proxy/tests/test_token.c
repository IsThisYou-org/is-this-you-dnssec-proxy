#include "ity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

static void expect(int cond, const char *message)
{
    if (!cond) {
        fprintf(stderr, "fail: %s\n", message);
        failures++;
    }
}

static void write_file(const char *path, const char *text)
{
    FILE *file = fopen(path, "w");
    fputs(text, file);
    fclose(file);
}

int main(void)
{
    char dir[] = "/tmp/ity-token-XXXXXX";
    char path[256];
    char *token = NULL;
    if (!mkdtemp(dir))
        return 1;
    snprintf(path, sizeof path, "%s/ity_token", dir);
    write_file(path, "token-one\n");
    expect(ity_token_load(path, &token) == 0, "load");
    expect(token && strcmp(token, "token-one") == 0, "stripped newline");
    free(token);
    token = NULL;
    write_file(path, "bad token");
    expect(ity_token_load(path, &token) != 0, "reject space");
    expect(token == NULL, "no token on failure");
    write_file(path, "\n");
    expect(ity_token_load(path, &token) != 0, "reject empty");
    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    return 0;
}
