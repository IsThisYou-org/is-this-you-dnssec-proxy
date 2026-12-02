"""DNS name and address canonicalisation."""

from __future__ import annotations

import ipaddress
import re

from ity.errors import ItyError

_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_TOKEN = re.compile(r"[A-Za-z0-9._:-]{8,128}")


def canonical_ip(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError as exc:
        raise ItyError(f"not an IP address: {text}") from exc


def check_token(token: str) -> str:
    if not _TOKEN.fullmatch(token):
        raise ItyError("token must be 8-128 characters from [A-Za-z0-9._:-]")
    return token


def canonical_zone(name: str) -> str:
    text = name.strip().lower().rstrip(".")
    if not text or len(text) > 253:
        raise ItyError(f"bad zone name: {name}")
    labels = text.split(".")
    if any(not _LABEL.fullmatch(label) for label in labels):
        raise ItyError(f"bad zone name: {name}")
    return text + "."


def dname_wire(name: str) -> bytes:
    """Uncompressed wire form of an absolute name."""
    text = name.strip().lower().rstrip(".")
    if text == "":
        return b"\x00"
    out = bytearray()
    for label in text.split("."):
        raw = label.encode("ascii")
        if not raw or len(raw) > 63:
            raise ItyError(f"bad name: {name}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    if len(out) > 255:
        raise ItyError(f"name is too long: {name}")
    return bytes(out)
