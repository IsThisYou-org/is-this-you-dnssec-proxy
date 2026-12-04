"""DNS type names used in NODATA bitmaps.

The proxy adds RRSIG and NSEC itself. Meta-types are rejected so a list
cannot name OPT, ANY, or the 128-255 range.
"""

from __future__ import annotations

from ity.errors import ItyError

_BY_NAME = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "NAPTR": 35,
    "CERT": 37,
    "DNAME": 39,
    "DS": 43,
    "SSHFP": 44,
    "RRSIG": 46,
    "NSEC": 47,
    "DNSKEY": 48,
    "TLSA": 52,
    "SMIMEA": 53,
    "CDS": 59,
    "CDNSKEY": 60,
    "OPENPGPKEY": 61,
    "CAA": 257,
    "URI": 256,
    "SVCB": 64,
    "HTTPS": 65,
}
_BY_NUMBER = {number: name for name, number in _BY_NAME.items()}


def _meta(number: int) -> bool:
    return number == 0 or number == 41 or 128 <= number <= 255


def canonical_type(token: str) -> str:
    text = token.strip().upper()
    if not text:
        raise ItyError("empty type name")
    if text in _BY_NAME:
        return text
    if text.startswith("TYPE") and text[4:].isdigit():
        number = int(text[4:])
        if number > 65535 or _meta(number):
            raise ItyError(f"type {text} is not an ordinary type")
        return _BY_NUMBER.get(number, f"TYPE{number}")
    raise ItyError(f"unknown type {token.strip()}")


def parse_type_list(text: str) -> list[str]:
    """Comma-separated mnemonics. An empty string is an explicit empty list."""
    if text.strip() == "":
        return []
    found = []
    for part in text.split(","):
        name = canonical_type(part)
        if name in found:
            raise ItyError(f"duplicate type {name}")
        found.append(name)
    if len(found) > 32:
        raise ItyError("type list is longer than 32")
    return found


def format_type_list(types: list[str]) -> str:
    return ",".join(types)
