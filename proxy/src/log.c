#include "ity.h"

#include <stdarg.h>
#include <stdio.h>
#include <syslog.h>

static int g_stderr;

void ity_log_init(int also_stderr)
{
    g_stderr = also_stderr;
    openlog("ity-proxy", LOG_PID | LOG_NDELAY, LOG_DAEMON);
}

void ity_log(int priority, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsyslog(priority, fmt, ap);
    va_end(ap);
    if (g_stderr) {
        va_start(ap, fmt);
        fprintf(stderr, "ity-proxy: ");
        vfprintf(stderr, fmt, ap);
        fputc('\n', stderr);
        fflush(stderr);
        va_end(ap);
    }
}
