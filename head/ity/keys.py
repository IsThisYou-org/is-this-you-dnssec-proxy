"""ECDSA P-256 zone keys and DS records. Algorithm 13 only."""

from __future__ import annotations

import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric import ec

from ity.errors import ItyError
from ity.names import dname_wire

KSK_FLAGS = 257
ZSK_FLAGS = 256
ALGORITHM = 13
PROTOCOL = 3
DS_SHA256 = 2


def generate_p256() -> tuple[str, str]:
    """Return (private_b64, public_b64). Public key is the raw 64-byte X||Y DNS form."""
    key = ec.generate_private_key(ec.SECP256R1())
    private = key.private_numbers().private_value.to_bytes(32, "big")
    numbers = key.public_key().public_numbers()
    public = numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    derived = ec.derive_private_key(int.from_bytes(private, "big"), ec.SECP256R1())
    again = derived.public_key().public_numbers()
    check = again.x.to_bytes(32, "big") + again.y.to_bytes(32, "big")
    if check != public:
        raise ItyError("key generation did not round-trip")
    return _b64(private), _b64(public)


def decode_public(public_b64: str) -> bytes:
    try:
        raw = base64.b64decode(public_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise ItyError("public key is not base64") from exc
    if len(raw) != 64:
        raise ItyError("ECDSA P-256 public key must be 64 bytes")
    return raw


def dnskey_rdata(flags: int, public: bytes) -> bytes:
    return flags.to_bytes(2, "big") + bytes((PROTOCOL, ALGORITHM)) + public


def key_tag(rdata: bytes) -> int:
    """RFC 4034 appendix B key tag."""
    accumulator = 0
    for index, byte in enumerate(rdata):
        accumulator += byte if index & 1 else byte << 8
    accumulator += (accumulator >> 16) & 0xFFFF
    return accumulator & 0xFFFF


def ds_sha256(zone: str, flags: int, public: bytes) -> tuple[int, str]:
    rdata = dnskey_rdata(flags, public)
    digest = hashlib.sha256(dname_wire(zone) + rdata).hexdigest()
    return key_tag(rdata), digest


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
