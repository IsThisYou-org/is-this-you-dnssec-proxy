# Is This You — DNSSEC signing proxy

Issuers in the Is This You identity system can publish from an ordinary
unsigned authoritative DNS server. [`proxy/`](proxy/) sits in front of that
server and DNSSEC-signs every answer on the fly. [`head/`](head/) keeps the
zone keys, tells each proxy what to sign, and drives rollovers.

This is a simple option. Operators can sign the zones any other way that suits them.

Each zone is signed with one algorithm, chosen for that zone: ECDSA P-256
with SHA-256 (DNSSEC algorithm 13, RFC 6605) or ECDSA P-384 with SHA-384
(algorithm 14). The default is 13. A zone's KSK and ZSK use that same
algorithm. `ity-admin ds` prints two DS records for each KSK, SHA-256 then
SHA-384.

Each proxy downloads the zones it serves. That is every serveable zone unless
`proxy zones` names a shorter list. For each of those zones the download
carries the upstreams that proxy queries: its override for the zone, or its
default list when it has no override. A proxy may keep a local copy of a
zone in the Knot DNS secondary that runs inside the proxy container. The
resolved upstreams are then the primaries for that copy, and the proxy
queries the local copy. An optional TSIG key can authenticate transfer and
NOTIFY. A zone may set NODATA type lists and TTL bounds; otherwise the
config defaults apply, and otherwise the proxy keeps its built-in bitmap
and the zone TTL cap. Delegation NS is not signed.

| Directory | Role |
| --- | --- |
| [`proxy/`](proxy/) | C signer (ldns). Do53 UDP and TCP. |
| [`head/`](head/) | Python head end. Keys, rollover, per-proxy config. HTTP API: [`head/openapi.yaml`](head/openapi.yaml). |

Both images are Alpine 3.24, run with a read-only root, and keep their writable
state on a volume mounted at `/opt/data`. Logs go through syslog. See each
README for `SYSLOG_SERVER`, `SYSLOG_STDOUT`, and the default file
`/opt/data/logs/messages`.

## dnsdist

A dnsdist packet cache in front of the proxy is out of scope. The cache
counts TTLs down and does not raise them unless `minTTL` is set. `maxTTL`
only lowers a TTL. If you add a cache, do not set `minTTL` above the proxy's
per-zone TTL cap, and keep it well under the RRSIG validity. Do not serve
stale entries (`staleTTL`, or `setStaleCacheEntriesTTL`). Either of those can
replay an expired signature or denial.

## Licence

MIT. See [LICENSE](LICENSE).
