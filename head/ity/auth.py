"""Which address is allowed to speak for a proxy."""

from __future__ import annotations

from ity.errors import ItyError
from ity.names import canonical_ip


def client_ip(peer: str, forwarded_for: str | None, trusted_nginx: str | None) -> str:
    """Use X-Forwarded-For only when the TCP peer is the trusted nginx."""
    peer_ip = canonical_ip(peer)
    if trusted_nginx is None or peer_ip != canonical_ip(trusted_nginx):
        return peer_ip
    if not forwarded_for:
        raise ItyError("missing forwarding header")
    first = forwarded_for.split(",", 1)[0].strip()
    return canonical_ip(first)
