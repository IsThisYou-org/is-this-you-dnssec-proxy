"""WSGI config service. Gunicorn imports ity.app:application."""

from __future__ import annotations

import calendar
import hmac
import json
import logging
import os
import time
from logging.handlers import SysLogHandler

from ity.auth import client_ip
from ity.errors import ItyError
from ity.store import Store

log = logging.getLogger("ity-head")


def setup_logging() -> None:
    if log.handlers:
        return
    log.setLevel(logging.INFO)
    handler = None
    if os.path.exists("/dev/log"):
        try:
            handler = SysLogHandler(address="/dev/log", facility=SysLogHandler.LOG_DAEMON)
        except OSError:
            handler = None
    if handler is None:
        handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("ity-head: %(message)s"))
    log.addHandler(handler)


def make_application(store: Store, trusted_nginx: str | None):
    setup_logging()

    def application(environ, start_response):
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "")
        if method != "GET":
            return _send(start_response, "405 Method Not Allowed", {"Allow": "GET"}, b"")
        if path != "/v1/config":
            return _send(start_response, "404 Not Found", {}, b"")
        try:
            ip = client_ip(environ.get("REMOTE_ADDR", ""), environ.get("HTTP_X_FORWARDED_FOR"), trusted_nginx)
        except ItyError:
            log.info("rejected unforwarded request")
            return _forbidden(start_response)
        token = environ.get("HTTP_X_ITY_TOKEN", "")
        proxy = None
        try:
            proxy = store.proxy_by_ip(ip)
        except ItyError:
            proxy = None
        if proxy is None or not token or not hmac.compare_digest(proxy.token, token):
            log.info("rejected %s", ip)
            return _forbidden(start_response)
        generation, updated, document = store.snapshot(proxy.ip)
        body = json.dumps(document, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        etag = f'"{generation}"'
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store, private",
            "ETag": etag,
        }
        if updated > 0:
            headers["Last-Modified"] = http_date(updated)
        if _etag_matches(environ.get("HTTP_IF_NONE_MATCH", ""), etag):
            log.info("config %s 304 gen=%s", ip, generation)
            return _send(start_response, "304 Not Modified", headers, b"")
        if "HTTP_IF_NONE_MATCH" not in environ and _not_modified_since(environ.get("HTTP_IF_MODIFIED_SINCE"), updated):
            log.info("config %s 304 gen=%s", ip, generation)
            return _send(start_response, "304 Not Modified", headers, b"")
        log.info("config %s 200 gen=%s", ip, generation)
        return _send(start_response, "200 OK", headers, body)

    return application


def http_date(timestamp: int) -> str:
    return time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime(timestamp))


def parse_http_date(value: str) -> int | None:
    for fmt in ("%a, %d %b %Y %H:%M:%S GMT", "%A, %d-%b-%y %H:%M:%S GMT", "%a %b %d %H:%M:%S %Y"):
        try:
            return int(calendar.timegm(time.strptime(value, fmt)))
        except ValueError:
            continue
    return None


def _etag_matches(header: str, etag: str) -> bool:
    if not header:
        return False
    for part in header.split(","):
        item = part.strip()
        if item == "*":
            return True
        if item.startswith("W/"):
            item = item[2:].strip()
        if item == etag:
            return True
    return False


def _not_modified_since(header: str | None, updated: int) -> bool:
    if not header or updated <= 0:
        return False
    parsed = parse_http_date(header.strip())
    return parsed is not None and updated <= parsed


def _forbidden(start_response):
    body = b'{"error":"forbidden"}\n'
    return _send(start_response, "403 Forbidden", {
        "Content-Type": "application/json",
        "Cache-Control": "no-store"
    }, body)


def _send(start_response, status: str, headers: dict, body: bytes):
    merged = {"Content-Length": str(len(body))}
    merged.update(headers)
    start_response(status, list(merged.items()))
    return [body]


_application = None


def application(environ, start_response):
    """Lazy so importing this module in tests does not open /opt/data."""
    global _application
    if _application is None:
        db_path = os.environ.get("ITY_DB", "/opt/data/ity.sqlite")
        nginx_map = os.environ.get("ITY_NGINX_MAP", "/opt/data/nginx/ity-tokens.conf")
        trusted = os.environ.get("ITY_TRUSTED_NGINX") or None
        store = Store(db_path, nginx_map_path=nginx_map)
        store.write_nginx_map()
        _application = make_application(store, trusted)
    return _application(environ, start_response)
