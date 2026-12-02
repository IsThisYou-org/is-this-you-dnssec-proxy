#include "ity.h"

#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

/* Clear supplementary groups, then gid, then uid. Called only while root,
 * after the token file has been read and the DNS sockets are bound, and
 * before any config fetch.
 */
int ity_drop_privileges(const char *username)
{
    struct passwd *pw;
    if (!username || !username[0]) {
        ity_log(LOG_ERR, "no run-as user");
        return -1;
    }
    if (geteuid() != 0) {
        ity_log(LOG_NOTICE, "not root; staying uid %ld", (long)geteuid());
        return 0;
    }
    errno = 0;
    pw = getpwnam(username);
    if (!pw) {
        ity_log(LOG_ERR, "user %s: %s", username, errno ? strerror(errno) : "not found");
        return -1;
    }
    if (setgroups(0, NULL) != 0) {
        ity_log(LOG_ERR, "setgroups: %s", strerror(errno));
        return -1;
    }
    if (setgid(pw->pw_gid) != 0) {
        ity_log(LOG_ERR, "setgid: %s", strerror(errno));
        return -1;
    }
    if (setuid(pw->pw_uid) != 0) {
        ity_log(LOG_ERR, "setuid: %s", strerror(errno));
        return -1;
    }
    if (setuid(0) == 0 || geteuid() == 0 || getuid() != pw->pw_uid) {
        ity_log(LOG_ERR, "privilege drop failed: still able to be root");
        return -1;
    }
    ity_log(LOG_NOTICE, "dropped privileges to %s", username);
    return 0;
}
