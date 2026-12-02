"""gunicorn settings. Logs go to syslog; the control socket is on tmpfs."""

import os

bind = os.environ.get("ITY_BIND", "0.0.0.0:8080")
workers = 1
threads = 4
worker_class = "gthread"
timeout = 30
graceful_timeout = 10
keepalive = 5
syslog = True
syslog_facility = "daemon"
# Discard the file copy. syslog=True is where the logs go.
errorlog = "/dev/null"
accesslog = None
disable_redirect_access_to_syslog = True
forwarded_allow_ips = ""
control_socket = "/dev/shm/gunicorn.ctl"
proc_name = "ity-head"
pidfile = None
preload_app = False
capture_output = False
worker_tmp_dir = "/dev/shm"
