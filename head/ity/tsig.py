"""TSIG key names, algorithms, and secrets for zone transfer and NOTIFY."""

from __future__ import annotations

import base64
import binascii
import re

from ity.errors import ItyError
from ity.names import canonical_zone

TSIG_ALGORITHMS = ("hmac-sha256", "hmac-sha384", "hmac-sha512")
_ALGORITHM = re.compile(r"hmac-sha(?:256|384|512)")
_SECRET_MAX = 128


def canonical_tsig_name(name: str) -> str:
    """A TSIG key name is a DNS name. Stored in canonical form."""
    try:
        return canonical_zone(name)
    except ItyError as exc:
        raise ItyError(f"tsig name is not a DNS name: {name}") from exc


def check_tsig_algorithm(algorithm: str) -> str:
    text = algorithm.strip().lower()
    if not _ALGORITHM.fullmatch(text) or text not in TSIG_ALGORITHMS:
        raise ItyError("tsig algorithm must be hmac-sha256, hmac-sha384, or hmac-sha512")
    return text


def check_tsig_secret(secret: str) -> str:
    text = secret.strip()
    if not text:
        raise ItyError("tsig secret is empty")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ItyError("tsig secret is not valid base64") from exc
    if not raw:
        raise ItyError("tsig secret is empty")
    if len(raw) > _SECRET_MAX:
        raise ItyError(f"tsig secret must be at most {_SECRET_MAX} bytes")
    return text
