# ity-proxy

Do53 front end. It forwards each query to the zone's unsigned authoritative
server, keeps that server's TTLs (capped), and DNSSEC-signs the answer.
Each zone uses the algorithm on its keys: ECDSA P-256 with SHA-256 (DNSSEC
algorithm 13, RFC 6605) or ECDSA P-384 with SHA-384 (algorithm 14). The KSK
and the ZSK use that same algorithm. The KSK signs the DNSKEY RRset. One
ZSK signs everything else. Signatures are r then s, 64 octets for algorithm
13 and 96 octets for algorithm 14. Extra ZSKs may be published and not
signing, and more than one KSK may sign DNSKEY, as the head end directs
during rollover.

Keys and config live only in memory. Nothing under `/opt/data` is a key.

## Token

The recommended way to give the proxy its head-end token is a file, not an
environment variable. On the host, mode `0400`, owned by root. Bind-mount it
read-only at `/run/secrets/ity_token`. The process starts as root, reads that
file once, binds UDP and TCP, then drops to the run-as user before it fetches
the config or sends any network traffic. It sends the token on later polls as
the `X-ITY-Token` header. `ITY_TOKEN`, if set, is ignored.

`ITY_TOKEN_FILE` overrides the path. Leave it unset in production so the
default `/run/secrets/ity_token` is used. `/run` in the image is a symlink to
`/dev/shm`; the bind mount is still the path above.

## Run

The root filesystem is read-only. `/tmp` and `/run` are symlinks to `/dev/shm`.

```sh
date +%Y%m%d.%H%M > build.txt
docker build -t ity-proxy .
docker run --read-only \
  -v ity-proxy-data:/opt/data \
  -p 53:53/udp -p 53:53/tcp \
  --mount type=bind,src=/secure/ity_token,dst=/run/secrets/ity_token,readonly \
  -e ITY_CONFIG_URL=https://head.example/v1/config \
  ity-proxy
```

The process drops to the `ity` user with `setgroups`, then `setgid`, then
`setuid`, and checks that `setuid(0)` fails afterwards. `CMD` is
`/usr/local/bin/start_up`, so `docker run … ity-proxy sh` still works for
debugging.

The run-as account defaults to `ity`. Override it with `ITY_USER` or
`--user NAME`.

`build.txt` is the image version (`/usr/local/etc/build.txt`). It is not
committed. The binary is static, built in the image against Alpine's
OpenSSL libraries and ldns 1.8.4 from source.

The DNS sockets are bound before the privilege drop. Answers start only after
the first config download succeeds. After that the proxy polls with `ETag`
and `If-Modified-Since` (`ITY_POLL_SECONDS`, default 10, range 1–300). A
rejected token stops serving until the head end accepts it again.

Other environment variables, all optional: `ITY_CA_FILE` (default system CA
bundle), `ITY_LISTEN_ADDR`, `ITY_LISTEN_PORT` (default 53). RRSIG lifetime,
TTL cap, upstreams, local copies, TSIG keys, and signing keys come from the
head end, not from the environment. Knot DNS runs in the same container and
is not configured separately.

## Upstreams

The head end sends, on each zone, the unsigned servers this proxy queries
for that zone. The list has one to eight addresses. The proxy queries those
servers and does not keep an upstream list of its own.

When a zone has `local_copy` true, Knot DNS inside the container keeps a
secondary copy of that zone. Knot listens only on `127.0.0.1` port 5353.
The proxy queries that address, and the health checks and signing path use
it the same way they use any other upstream. The zone's `upstreams` are
the primaries Knot transfers from. Zone files and journals live under
`/opt/data/knot`. Knot's configuration, control socket, and runtime files
live under `/dev/shm/knot`. Knot logs to syslog. The proxy writes
`knot.conf` from the downloaded config and asks Knot to reload whenever
that config changes. A zone with `local_copy` false is left out of Knot.

NOTIFY on UDP or TCP port 53 is accepted only for a zone that has
`local_copy` true, and only when the sender's IP address is one of that
zone's upstreams. The proxy forwards the original packet to Knot, including
any TSIG signature, and relays Knot's reply. Any other NOTIFY is answered
REFUSED. When the zone has a `tsig` object, Knot uses that key for the
transfer and requires it on the forwarded NOTIFY.

The proxy keeps a smoothed round-trip time for each server. A query is sent
to one server chosen at random from those whose smoothed time is close to
the fastest: within half of that time, or within 1 ms when that half is
smaller. The timeout for that attempt is the smoothed time plus four times
the measured variance, never shorter than 50 ms or longer than 1 s. The
first sample is stored as-is. Until then the server is treated as 100 ms,
so unmeasured servers share queries. A timeout, a connection error,
SERVFAIL, or REFUSED raises that server's selection value and doubles its
timeout, and the query continues with the next server. TCP is opened to an
upstream when its UDP answer has the TC bit. That attempt waits three times
the UDP timeout, at least 200 ms and at most 1 s.

Every server is checked before the proxy answers any query, and then every
30 seconds, including servers that queries are not using. The check is a
SOA query for the zone apex and waits up to 1 second. Its round trip updates
the smoothed time. A failed check leaves the server out of query selection
until a later check succeeds. The SOA serial is compared using RFC 1982
arithmetic. The newest serial among the servers that answered is kept, and
a server whose serial is behind that one is left out until a check shows it
has caught up. A server that did not answer does not hold the others back.

## Client UDP size

A UDP answer larger than the buffer the client advertised is truncated to
whole records and the TC bit is set, so the client retries over TCP. With
no EDNS the buffer is 512 bytes. With EDNS it is the client's advertised
size, at least 512 and at most 1232. Records are removed from the end of
the additional section, then authority, then the answer, until the message
fits. The question, the response code, and the EDNS OPT record stay. A TCP
answer is the full message, up to 65535 bytes.

## Syslog

`/usr/local/bin/start_syslog` is the standard one:

- `SYSLOG_SERVER` set: `syslogd -n -R $SYSLOG_SERVER`
- else `SYSLOG_STDOUT=Y`: `syslogd -n -O -` (stdout, for systemd or a test)
- else: `/opt/data/logs/messages`

## What it signs

Positive answers are signed with the active ZSK. Each record TTL, including
the SOA MINIMUM and the TTL copied onto an NSEC, is clamped to the zone's
resolved minimum and maximum. The maximum is `ttl_max` on the zone, then
`ttl_max` in the config `defaults`, then the zone's `ttl_cap`. The minimum
is `ttl_min` in that same order, and there is no minimum when both are
omitted, so a TTL is not raised. RRSIG inception is fixed 300 seconds in
the past; the signature lifetime is the zone's `rrsig_validity`. The
resolved maximum plus that 300 seconds must not exceed the RRSIG lifetime.

DNSKEY queries at the apex are answered from the configured keys, at the
resolved maximum TTL, and signed by every active KSK. They are not forwarded.
Delegation NS is not signed. DS at the cut is signed, and so is the NSEC
that proves there is no DS.

## Compact denial (RFC 9824)

Nonexistent names (upstream NXDOMAIN), when the query has the DO bit, are
answered NOERROR with an empty answer, the SOA, and one NSEC. The NSEC owner
is the query name, the next name is that name plus a leading label of a
single zero octet, and the type bitmap is only RRSIG, NSEC, and NXNAME (type
128). A query with the CO bit (EDNS flag 0x4000) gets the same NSEC with
rcode NXDOMAIN. Without DO, the original NXDOMAIN is passed through unsigned.

A name that exists but lacks the type uses the same minimal NSEC shape
without NXNAME. The bitmap is the zone's `apex_types` or
`below_apex_types` (zone value, then the config `defaults`), plus RRSIG
and NSEC, without the queried type. When neither list is set, the bitmap
is every ordinary type from 1 to 1023 except the queried type and the
meta-type range, so one proof cannot deny a type the upstream might still
hold. Unsigned delegations get the RFC 9824
next-name (a zero octet appended to the first label) and an NS NSEC with no
DS bit. An explicit NXNAME query is FORMERR.

NSEC3 is not implemented. RFC 9824 says it has no advantage for online signing.

## dnsdist

A dnsdist packet cache in front counts each answer's TTL down. It does not
raise a TTL unless `minTTL` is set. `maxTTL` only lowers one, so it is not
the setting that can outlive a signature.

Do not set `minTTL` above the proxy's resolved TTL maximum, and keep it well
under the RRSIG validity. Do not serve stale cache entries (`staleTTL`, or
`setStaleCacheEntriesTTL`). Either of those can replay an expired signature
or denial.

## Local build

```sh
sudo apt-get install libldns-dev libssl-dev pkg-config
make -C proxy
make -C proxy test
```
