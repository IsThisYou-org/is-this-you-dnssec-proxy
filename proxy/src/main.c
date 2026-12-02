#include "ity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#define ITY_TOKEN_PATH "/run/secrets/ity_token"

static void log_build(void)
{
    FILE *file = fopen("/usr/local/etc/build.txt", "r");
    char line[64];
    if (!file)
        return;
    if (fgets(line, sizeof line, file)) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        ity_log(LOG_NOTICE, "build %s", line);
    }
    fclose(file);
}

static int poll_seconds(void)
{
    const char *text = getenv("ITY_POLL_SECONDS");
    long value = 10;
    if (text && text[0]) {
        char *end = NULL;
        value = strtol(text, &end, 10);
        if (!end || *end)
            value = 10;
    }
    if (value < 1)
        value = 1;
    if (value > 300)
        value = 300;
    return (int)value;
}

static const char *run_user(int argc, char **argv)
{
    const char *user = getenv("ITY_USER");
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--user") == 0 && i + 1 < argc)
            user = argv[++i];
    }
    if (!user || !user[0])
        user = "ity";
    return user;
}

static int fetch_until_ready(void)
{
    int delay = 1;
    while (!ity_stopping()) {
        int status = 0;
        int rc = ity_fetch_install(&status);
        if (rc == 1)
            return 0;
        if (rc == -2)
            ity_log(LOG_ERR, "head end rejected the token; retrying");
        else
            ity_log(LOG_ERR, "config download failed (http %d); retrying", status);
        for (int i = 0; i < delay && !ity_stopping(); i++)
            sleep(1);
        if (delay < 30)
            delay *= 2;
    }
    return 1;
}

int main(int argc, char **argv)
{
    const char *stderr_flag = getenv("ITY_LOG_STDERR");
    const char *url = getenv("ITY_CONFIG_URL");
    const char *token_file = getenv("ITY_TOKEN_FILE");
    const char *ca_file = getenv("ITY_CA_FILE");
    const char *user = run_user(argc, argv);
    char *token = NULL;
    ity_log_init(stderr_flag && strcmp(stderr_flag, "Y") == 0);
    log_build();
    ity_install_signals();
    if (!token_file || !token_file[0])
        token_file = ITY_TOKEN_PATH;
    if (getenv("ITY_TOKEN") != NULL)
        ity_log(LOG_WARNING, "ITY_TOKEN is ignored; the token is read from %s", token_file);
    if (!url || !url[0]) {
        ity_log(LOG_ERR, "ITY_CONFIG_URL is required");
        return 1;
    }
    /* Root-owned mode 0400. Read it before dropping privileges. */
    if (ity_token_load(token_file, &token) != 0) {
        ity_log(LOG_ERR, "cannot read token file %s", token_file);
        return 1;
    }
    ity_log(LOG_NOTICE, "read head-end token from %s", token_file);
    if (ity_listen() != 0) {
        explicit_bzero(token, strlen(token));
        free(token);
        return 1;
    }
    if (ity_drop_privileges(user) != 0) {
        explicit_bzero(token, strlen(token));
        free(token);
        return 1;
    }
    if (ity_http_configure(url, token, ca_file) != 0) {
        explicit_bzero(token, strlen(token));
        free(token);
        return 1;
    }
    explicit_bzero(token, strlen(token));
    free(token);
    token = NULL;
    if (fetch_until_ready() != 0)
        return 0;
    return ity_serve(poll_seconds());
}
