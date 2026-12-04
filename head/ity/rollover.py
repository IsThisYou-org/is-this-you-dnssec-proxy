"""ZSK pre-publish and KSK double-signature rollovers.

Only these two methods exist. State is derived from each key's Unix timestamps
(created, published, activated, retired, removed) plus, for a KSK, the time the
operator confirmed the new DS is at the parent. There is no step counter.
"""

from __future__ import annotations

from dataclasses import dataclass

from ity.errors import ItyError, TooEarly


@dataclass(frozen=True)
class KeyView:
    id: int
    role: str
    created: int
    published: int | None
    activated: int | None
    retired: int | None
    removed: int | None
    ds_at_parent: int | None


@dataclass(frozen=True)
class Timing:
    ttl_cap: int
    rrsig_validity: int
    ds_ttl: int


@dataclass(frozen=True)
class Step:
    phase: str
    summary: str
    next_command: str | None
    earliest: int | None

    def ready(self, now: int) -> bool:
        if self.next_command is None:
            return False
        return self.earliest is None or now >= self.earliest


def zsk_step(keys: list[KeyView], timing: Timing) -> Step:
    published = _published(keys, "zsk")
    if len(published) == 0:
        return Step("missing", "no ZSK is published", "keys generate", None)
    if len(published) == 1:
        key = published[0]
        if _signing(key):
            return Step("steady", "one ZSK is signing", "zsk start", None)
        return _inconsistent("ZSK")
    if len(published) > 2:
        return _inconsistent("ZSK")
    older, newer = _order(published)
    if _signing(older) and newer.activated is None and newer.retired is None:
        earliest = _must(newer.published) + timing.ttl_cap
        return Step(
            "prepublish",
            "new ZSK is published and not signing; wait out the DNSKEY TTL before switching",
            "zsk switch",
            earliest,
        )
    if _signing(newer) and older.retired is not None and not _signing(older):
        earliest = older.retired + max(timing.rrsig_validity, timing.ttl_cap)
        return Step(
            "switched",
            "new ZSK is signing and the previous ZSK is still published; "
            "wait out the RRSIG validity and TTL before removing it",
            "zsk finish",
            earliest,
        )
    return _inconsistent("ZSK")


def ksk_step(keys: list[KeyView], timing: Timing) -> Step:
    published = _published(keys, "ksk")
    if len(published) == 0:
        return Step("missing", "no KSK is published", "keys generate", None)
    if len(published) == 1:
        key = published[0]
        if _signing(key):
            return Step("steady", "one KSK is signing the DNSKEY RRset", "ksk start", None)
        return _inconsistent("KSK")
    if len(published) > 2:
        return _inconsistent("KSK")
    older, newer = _order(published)
    if _signing(older) and _signing(newer):
        if newer.ds_at_parent is None:
            earliest = _must(newer.published) + timing.ttl_cap
            return Step(
                "double-sign",
                "both KSKs are signing the DNSKEY RRset; wait out the DNSKEY TTL, "
                "then add the new DS records at the parent",
                "ksk ds-submitted",
                earliest,
            )
        earliest = newer.ds_at_parent + timing.ds_ttl
        return Step(
            "ds-submitted",
            "both KSKs are signing and the new DS records have been submitted; "
            "wait out the parent DS TTL before removing the previous KSK",
            "ksk finish",
            earliest,
        )
    return _inconsistent("KSK")


def require_step(kind: str, step: Step, command: str, now: int, force: bool) -> None:
    if step.next_command != command:
        nxt = step.next_command or "none"
        raise ItyError(f"cannot run {command}: {kind} phase is {step.phase} ({step.summary}); next is {nxt}")
    if step.earliest is not None and now < step.earliest and not force:
        raise TooEarly(command, step.earliest)


def _published(keys: list[KeyView], role: str) -> list[KeyView]:
    return [key for key in keys if key.role == role and key.removed is None and key.published is not None]


def _signing(key: KeyView) -> bool:
    return key.activated is not None and key.retired is None


def _order(keys: list[KeyView]) -> tuple[KeyView, KeyView]:
    ordered = sorted(keys, key=lambda key: (key.created, key.id))
    return ordered[0], ordered[1]


def _must(value: int | None) -> int:
    if value is None:
        raise ItyError("published key is missing its published timestamp")
    return value


def _inconsistent(kind: str) -> Step:
    return Step("inconsistent", f"{kind} timestamps do not match a known rollover step", None, None)
