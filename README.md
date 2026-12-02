# Is This You — DNSSEC signing proxy

Issuers in the Is This You identity system can publish from an ordinary
unsigned authoritative DNS server. [`proxy/`](proxy/) sits in front of that
server and DNSSEC-signs every answer on the fly. [`head/`](head/) keeps the
zone keys, tells each proxy what to sign, and drives rollovers.

This is a simple option. Operators can sign the zones any other way that suits them.

| Directory | Role |
| --- | --- |
| [`proxy/`](proxy/) | C signer (ldns). Do53 UDP and TCP. |
| [`head/`](head/) | Python head end. Keys, rollover, per-proxy config. |

Both images are Alpine 3.24, run with a read-only root, and keep their writable
state on a volume mounted at `/opt/data`. Logs go through syslog. See each
README for `SYSLOG_SERVER`, `SYSLOG_STDOUT`, and the default file
`/opt/data/logs/messages`.

## dnsdist

A dnsdist cache in front of the proxy is out of scope. If you add one, its
maximum cache TTL must stay at or below both the RRSIG validity and the
negative TTL (the per-zone TTL cap). A longer cache would replay a signature
or a denial after it has expired.

## Licence

MIT. See [LICENSE](LICENSE).
