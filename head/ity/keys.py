"""Zone keys and DS records.

The head end and the proxy share one DNSSEC algorithm. RFC 4035 requires the
KSK and the ZSK of a zone to use the same algorithm, so there is no per-zone
choice. Edit DNSSEC to move to another curve.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec

from ity.errors import ItyError
from ity.names import dname_wire

KSK_FLAGS = 257
ZSK_FLAGS = 256
PROTOCOL = 3


@dataclass(frozen=True)
class DsDigest:
    """One DS digest, in the order operators publish them.

    hash_name is the hashlib name, for example "sha256".
    """

    number: int
    name: str
    hash_name: str


@dataclass(frozen=True)
class DnssecAlgorithm:
    """ECDSA parameters and the DS digests printed for a KSK.

    scalar_octets is the private scalar and each of r and s. The DNSKEY
    public key and the RRSIG signature are both twice that (X||Y and r||s).
    """

    number: int
    curve: ec.EllipticCurve
    scalar_octets: int
    digests: tuple[DsDigest, ...]

    @property
    def public_octets(self) -> int:
        return self.scalar_octets * 2

    @property
    def signature_octets(self) -> int:
        return self.scalar_octets * 2


# ECDSA P-384 with SHA-384 (RFC 6605). DS digests are fixed: SHA-256
# (digest type 2, RFC 4509) then SHA-384 (digest type 4, RFC 6605).
DNSSEC = DnssecAlgorithm(
    number=14,
    curve=ec.SECP384R1(),
    scalar_octets=48,
    digests=(
        DsDigest(2, "SHA-256", "sha256"),
        DsDigest(4, "SHA-384", "sha384"),
    ),
)


@dataclass(frozen=True)
class DsRecord:
    key_tag: int
    digest_type: int
    digest: str


def generate_key() -> tuple[str, str]:
    """Return (private_b64, public_b64).

    The private key is the big-endian scalar. The public key is the raw
    X||Y encoding carried in a DNSKEY, each coordinate scalar_octets wide.
    """
    key = ec.generate_private_key(DNSSEC.curve)
    private = key.private_numbers().private_value.to_bytes(DNSSEC.scalar_octets, "big")
    numbers = key.public_key().public_numbers()
    public = _point(numbers.x, numbers.y)
    derived = ec.derive_private_key(int.from_bytes(private, "big"), DNSSEC.curve)
    again = derived.public_key().public_numbers()
    if _point(again.x, again.y) != public:
        raise ItyError("key generation did not round-trip")
    return _b64(private), _b64(public)


def _point(x: int, y: int) -> bytes:
    width = DNSSEC.scalar_octets
    return x.to_bytes(width, "big") + y.to_bytes(width, "big")


def decode_public(public_b64: str) -> bytes:
    try:
        raw = base64.b64decode(public_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise ItyError("public key is not base64") from exc
    if len(raw) != DNSSEC.public_octets:
        raise ItyError(f"public key must be {DNSSEC.public_octets} bytes for algorithm {DNSSEC.number}")
    return raw


def dnskey_rdata(flags: int, public: bytes) -> bytes:
    return flags.to_bytes(2, "big") + bytes((PROTOCOL, DNSSEC.number)) + public


def key_tag(rdata: bytes) -> int:
    """RFC 4034 appendix B key tag."""
    accumulator = 0
    for index, byte in enumerate(rdata):
        accumulator += byte if index & 1 else byte << 8
    accumulator += (accumulator >> 16) & 0xFFFF
    return accumulator & 0xFFFF


def ds_records(zone: str, flags: int, public: bytes) -> list[DsRecord]:
    """DS records for one DNSKEY, SHA-256 then SHA-384."""
    rdata = dnskey_rdata(flags, public)
    tag = key_tag(rdata)
    material = dname_wire(zone) + rdata
    return [
        DsRecord(key_tag=tag, digest_type=digest.number, digest=hashlib.new(digest.hash_name, material).hexdigest())
        for digest in DNSSEC.digests
    ]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
