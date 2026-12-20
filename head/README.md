# ity-head

Head end for the signing proxies. It generates a KSK and a ZSK for each
zone, ECDSA P-256 (DNSSEC algorithm 13, RFC 6605) unless the zone selects
algorithm 14 (ECDSA P-384). It stores the keys under `/opt/data`, and serves
each proxy its zones, upstreams, private keys, and lifetimes over HTTP.
James's nginx terminates TLS in front and is expected to reject a bad token
before the request is proxied. The head end checks the token again.

The HTTP service is only the config download (`GET /v1/config`). Adding a
proxy or a zone is done with `ity-admin` against the database. The nginx map
is written once, when the container starts, not when a proxy is added.

## Run

Read-only root, data volume at `/opt/data`.

```sh
date +%Y%m%d.%H%M > build.txt
docker build -t ity-head .
docker run --read-only \
  -v ity-head-data:/opt/data \
  -p 127.0.0.1:8080:8080 \
  -e ITY_TRUSTED_NGINX=127.0.0.1 \
  ity-head
```

`CMD` is `/usr/local/bin/start_up`, so a debugging command replaces it.
`ITY_TRUSTED_NGINX` is the address gunicorn sees for nginx. `X-Forwarded-For`
is used only when the TCP peer is that address; the header's first value is
the proxy's IP. Any other peer is authenticated by its own address, and a
forwarding header is ignored.

On start, the process writes `/opt/data/nginx/ity-tokens.conf`:

```
map "$remote_addr:$http_x_ity_token" $ity_ok {
    default 0;
    "<ip>:<token>" 1;
}
```

Include that file from the nginx `http` block and reject misses with
`if ($ity_ok = 0) { return 403; }`. The file is replaced atomically. Adding
or removing a proxy updates the database immediately, but the map file changes
only when the container is bounced. Reload nginx after that bounce.

Syslog matches the proxy: `SYSLOG_SERVER` forwards, `SYSLOG_STDOUT=Y` logs to
stdout (`syslogd -n -O -`), and otherwise the file is
`/opt/data/logs/messages`.

Gunicorn logs to syslog, keeps its control socket at `/dev/shm/gunicorn.ctl`,
and does not write a PID file.

## Admin

`ity-admin` (in the image: `su-exec ity ity-admin`, or `python -m ity.cli`).
`--db` defaults to `/opt/data/ity.sqlite`.

```
ity-admin proxy add 203.0.113.10 the-token
ity-admin proxy remove 203.0.113.10
ity-admin zone add example.com
ity-admin zone add wide.example --algorithm 14
ity-admin zone tune example.com --ds-ttl 3600
ity-admin zone tune example.com --apex-types SOA,NS,DNSKEY,TXT,CAA,MX --below-apex-types TXT,CNAME --ttl-max 300 --ttl-min 30
ity-admin defaults set --below-apex-types TXT --ttl-max 300
ity-admin proxy zones 203.0.113.10 example.com
ity-admin proxy upstream add 203.0.113.10 192.0.2.53
ity-admin proxy upstream add 203.0.113.10 127.0.0.1 5300 --zone example.com
ity-admin proxy upstream clear 203.0.113.10
ity-admin proxy local-copy 203.0.113.10 on
ity-admin proxy local-copy 203.0.113.10 off --zone example.com
ity-admin proxy local-copy 203.0.113.10 clear --zone example.com
ity-admin tsig add xfer.example hmac-sha256 BASE64SECRET
ity-admin proxy tsig 203.0.113.10 xfer.example
ity-admin proxy tsig 203.0.113.10 xfer.example --zone example.com
ity-admin keys generate example.com
ity-admin ds example.com
ity-admin status example.com
ity-admin zsk start example.com
ity-admin zsk switch example.com
ity-admin zsk finish example.com
ity-admin ksk start example.com
ity-admin ksk ds-submitted example.com
ity-admin ksk finish example.com
```

Tokens are 8–128 characters from `[A-Za-z0-9._:-]`, one per proxy IP.
Defaults are RRSIG validity 7200 seconds, TTL cap 300 seconds, and parent DS
TTL 3600 seconds. The TTL cap plus the proxy's fixed 300 second clock skew
must not exceed the RRSIG validity.

`zone add --algorithm` is 13 or 14. 13 is ECDSA P-256 with SHA-256. 14 is
ECDSA P-384 with SHA-384. The default is 13. The KSK and the ZSK use the
zone's algorithm, and every key generated for the zone uses it, including
rollover keys. `zone tune --algorithm` changes it only before the zone has
keys. Any other value is rejected.

`zone tune` can also set `apex_types`, `below_apex_types`, `ttl_max`, and
`ttl_min`, or clear one with `--clear-apex-types` and the matching flags.
`defaults set` stores the same four fields for every zone that does not
override them. A type list is comma-separated mnemonics (`TXT,CNAME`) or
`TYPE` plus a number. An empty value is an explicit empty list. Clearing a
field makes the zone inherit again. `proxy zones` with names serves only
those zones; `--all` serves every zone, which is the default.

`proxy upstream add` stores an address on that proxy's default list.
`proxy upstream add --zone` stores an override used only for that zone.
Each list holds at most 8 addresses. The config a proxy downloads puts the
override on that zone when the override has an address, and the default
list on every other zone it serves. `proxy upstream clear` removes the
default list. `proxy upstream clear --zone` removes one override.
`proxy list` prints the default list, the overrides, and any zone that
would be served with no addresses (`no upstreams`). `status` and
`zone show` print the same gap for each proxy assigned the zone.

`proxy local-copy` is `off` unless it is turned `on`. That setting is the
default for every zone the proxy serves. `--zone` stores an override for
one zone. `clear --zone` drops that override so the zone follows the proxy
again. When the resolved value is on, the proxy keeps a local copy of the
zone and treats the resolved upstreams as the primaries for that copy.

`tsig add` stores a key name, an algorithm (`hmac-sha256`, `hmac-sha384`,
or `hmac-sha512`), and a base64 secret. `proxy tsig` attaches a key to a
proxy, or to one zone on that proxy with `--zone`. `proxy tsig clear`
removes the proxy key. `proxy tsig clear --zone` drops a per-zone
attachment so the zone uses the proxy key again. `proxy list`, `zone show`,
and `status` print `local_copy` and the TSIG key name.

The proxy resolves each of those four fields as the zone value, then the
config default, then a built-in fallback. The type fallback lists every
ordinary type except the one that was asked for. The maximum TTL falls
back to `ttl_cap`. There is no minimum unless one is set. The resolved
maximum plus 300 seconds must still fit in the zone's RRSIG validity.

`status` reads the key timestamps and prints the phase, the next command, and
the earliest time that command is safe. A step run before that time exits 2
unless `--force` is passed.

## Rollovers

Only two methods, chosen per key role. There is no generic rollover framework.
Each key stores Unix timestamps for created, published, activated, retired,
and removed. Those timestamps, not a step counter, are how the head end tells
that a rollover is in progress and when the next step is safe.

ZSK pre-publish. Only one ZSK signs.

1. `zsk start` publishes a second ZSK that does not sign.
2. Wait at least the DNSKEY TTL (the zone TTL cap).
3. `zsk switch` makes the new ZSK the signer and retires the old one. Both stay published.
4. Wait at least the maximum of the RRSIG validity and the TTL cap.
5. `zsk finish` removes the old ZSK.

KSK double-signature. Both KSKs are published and both sign DNSKEY.

1. `ksk start` adds the new KSK. Both sign.
2. Wait at least the DNSKEY TTL.
3. Publish the new DS records at the parent. `ds` prints SHA-256 then SHA-384 and says to keep the previous DS records. Then `ksk ds-submitted`.
4. Wait the parent DS TTL (`--ds-ttl` on the zone).
5. `ksk finish` removes the old KSK. Remove its DS records at the parent after that.

`ds_at_parent` on the new KSK is the Unix time `ksk ds-submitted` was run.
The parent TTL wait starts then, because the head end cannot see the parent.

## Config document

`GET /v1/config` with `X-ITY-Token`. The body is JSON for that caller:
generation, the zones it serves, the upstreams it should query for each of
those zones, and the private keys of keys that are still published. Every
key in a zone carries that zone's algorithm, 13 or 14. The zone's
`upstreams` array is the proxy's override for that zone, or the
proxy's default list when it has no override. `local_copy` is present and
true when that proxy keeps a local copy of the zone. `tsig` is present
when a TSIG key is attached for that proxy and zone; it carries `name`,
`algorithm`, and `secret`. Both fields are omitted when they are unset.
`ETag` is the generation.
`Cache-Control: no-store`. A zone is omitted until that resolved list is
non-empty and the zone has an active KSK and an active ZSK. The contract is
[openapi.yaml](openapi.yaml).
