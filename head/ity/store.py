"""SQLite state for proxies, zones, upstreams, and zone keys."""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass

from ity.errors import ItyError
from ity.keys import (
    DEFAULT_ALGORITHM,
    KSK_FLAGS,
    ZSK_FLAGS,
    decode_private,
    decode_public,
    generate_key,
    require_algorithm,
)
from ity.limits import (
    DEFAULT_DS_TTL,
    DEFAULT_RRSIG_VALIDITY,
    DEFAULT_TTL_CAP,
    DS_TTL_MAX,
    DS_TTL_MIN,
    INCEPTION_SKEW,
    RRSIG_MAX,
    RRSIG_MIN,
    TTL_MAX,
    TTL_MIN,
)
from ity.names import canonical_ip, canonical_zone, check_token
from ity.nginxmap import atomic_write, render_map
from ity.rollover import KeyView, Step, Timing, ksk_step, require_step, zsk_step
from ity.rrtypes import format_type_list
from ity.tsig import canonical_tsig_name, check_tsig_algorithm, check_tsig_secret

_ZONE_COLUMNS = (
    "name, rrsig_validity, ttl_cap, ds_ttl, created, apex_types, below_apex_types, ttl_max, ttl_min, algorithm")
_DEFAULT_APEX = "default_apex_types"
_DEFAULT_BELOW = "default_below_apex_types"
_DEFAULT_TTL_MAX = "default_ttl_max"
_DEFAULT_TTL_MIN = "default_ttl_min"
# Each proxy list holds at most this many addresses. The proxy rejects a longer one.
_UPSTREAM_MAX = 8

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tsig_keys (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    algorithm TEXT NOT NULL,
    secret TEXT NOT NULL,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS proxies (
    id INTEGER PRIMARY KEY,
    ip TEXT NOT NULL UNIQUE,
    token TEXT NOT NULL,
    created INTEGER NOT NULL,
    local_copy INTEGER NOT NULL DEFAULT 0 CHECK (local_copy IN (0, 1)),
    tsig_key_id INTEGER REFERENCES tsig_keys(id)
);
CREATE TABLE IF NOT EXISTS zones (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    rrsig_validity INTEGER NOT NULL,
    ttl_cap INTEGER NOT NULL,
    ds_ttl INTEGER NOT NULL,
    created INTEGER NOT NULL,
    apex_types TEXT,
    below_apex_types TEXT,
    ttl_max INTEGER,
    ttl_min INTEGER,
    algorithm INTEGER NOT NULL DEFAULT 13 CHECK (algorithm IN (13, 14))
);
CREATE TABLE IF NOT EXISTS proxy_zones (
    proxy_id INTEGER NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
    zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    PRIMARY KEY (proxy_id, zone_id)
);
CREATE TABLE IF NOT EXISTS proxy_upstreams (
    id INTEGER PRIMARY KEY,
    proxy_id INTEGER NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    port INTEGER NOT NULL,
    UNIQUE (proxy_id, address, port)
);
CREATE TABLE IF NOT EXISTS proxy_zone_upstreams (
    id INTEGER PRIMARY KEY,
    proxy_id INTEGER NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
    zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    port INTEGER NOT NULL,
    UNIQUE (proxy_id, zone_id, address, port)
);
CREATE TABLE IF NOT EXISTS proxy_zone_local_copy (
    proxy_id INTEGER NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
    zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    local_copy INTEGER NOT NULL CHECK (local_copy IN (0, 1)),
    PRIMARY KEY (proxy_id, zone_id)
);
CREATE TABLE IF NOT EXISTS proxy_zone_tsig (
    proxy_id INTEGER NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
    zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    tsig_key_id INTEGER NOT NULL REFERENCES tsig_keys(id),
    PRIMARY KEY (proxy_id, zone_id)
);
CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY,
    zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('ksk', 'zsk')),
    flags INTEGER NOT NULL,
    private_b64 TEXT NOT NULL,
    public_b64 TEXT NOT NULL,
    created INTEGER NOT NULL,
    published INTEGER,
    activated INTEGER,
    retired INTEGER,
    removed INTEGER,
    ds_at_parent INTEGER
);
"""


@dataclass(frozen=True)
class Proxy:
    ip: str
    token: str
    created: int
    local_copy: bool = False
    tsig_name: str | None = None


@dataclass(frozen=True)
class TsigKey:
    name: str
    algorithm: str
    secret: str
    created: int


@dataclass(frozen=True)
class Zone:
    name: str
    rrsig_validity: int
    ttl_cap: int
    ds_ttl: int
    created: int
    algorithm: int
    apex_types: str | None = None
    below_apex_types: str | None = None
    ttl_max: int | None = None
    ttl_min: int | None = None


@dataclass(frozen=True)
class Upstream:
    address: str
    port: int


@dataclass(frozen=True)
class ZoneResolution:
    """Upstreams one proxy would use for one zone."""

    proxy_ip: str
    upstreams: tuple[Upstream, ...]
    serveable: bool
    local_copy: bool = False
    tsig_name: str | None = None


@dataclass(frozen=True)
class Key:
    id: int
    role: str
    flags: int
    private_b64: str
    public_b64: str
    created: int
    published: int | None
    activated: int | None
    retired: int | None
    removed: int | None
    ds_at_parent: int | None

    def view(self) -> KeyView:
        return KeyView(
            id=self.id,
            role=self.role,
            created=self.created,
            published=self.published,
            activated=self.activated,
            retired=self.retired,
            removed=self.removed,
            ds_at_parent=self.ds_at_parent,
        )

    @property
    def active(self) -> bool:
        return self.removed is None and self.activated is not None and self.retired is None


@dataclass(frozen=True)
class ZoneStatus:
    zsk: Step
    ksk: Step


class Store:

    def __init__(self, path: str, now=None, nginx_map_path: str | None = None):
        self.path = path
        self.now = now or time.time
        self.nginx_map_path = nginx_map_path
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._bootstrap()

    def add_proxy(self, ip: str, token: str) -> None:
        canonical = canonical_ip(ip)
        secret = check_token(token)
        with self._tx(True) as conn:
            try:
                conn.execute(
                    "INSERT INTO proxies (ip, token, created) VALUES (?, ?, ?)",
                    (canonical, secret, self._now()),
                )
            except sqlite3.IntegrityError as exc:
                raise ItyError(f"proxy {canonical} already exists") from exc
            self._bump(conn)

    def remove_proxy(self, ip: str) -> None:
        canonical = canonical_ip(ip)
        with self._tx(True) as conn:
            cursor = conn.execute("DELETE FROM proxies WHERE ip = ?", (canonical, ))
            if cursor.rowcount == 0:
                raise ItyError(f"no proxy {canonical}")
            self._bump(conn)

    def list_proxies(self) -> list[Proxy]:
        with self._tx(False) as conn:
            rows = conn.execute(
                "SELECT proxies.ip AS ip, proxies.token AS token, proxies.created AS created, "
                "proxies.local_copy AS local_copy, tsig_keys.name AS tsig_name "
                "FROM proxies LEFT JOIN tsig_keys ON tsig_keys.id = proxies.tsig_key_id ORDER BY proxies.ip").fetchall(
                )
        return [_proxy(row) for row in rows]

    def proxy_by_ip(self, ip: str) -> Proxy | None:
        canonical = canonical_ip(ip)
        with self._tx(False) as conn:
            row = conn.execute(
                "SELECT proxies.ip AS ip, proxies.token AS token, proxies.created AS created, "
                "proxies.local_copy AS local_copy, tsig_keys.name AS tsig_name "
                "FROM proxies LEFT JOIN tsig_keys ON tsig_keys.id = proxies.tsig_key_id WHERE proxies.ip = ?",
                (canonical, ),
            ).fetchone()
        if row is None:
            return None
        return _proxy(row)

    def add_zone(
        self,
        name: str,
        rrsig_validity: int = DEFAULT_RRSIG_VALIDITY,
        ttl_cap: int = DEFAULT_TTL_CAP,
        ds_ttl: int = DEFAULT_DS_TTL,
        algorithm: int = DEFAULT_ALGORITHM,
    ) -> str:
        zone = canonical_zone(name)
        check_timings(rrsig_validity, ttl_cap, ds_ttl)
        chosen = require_algorithm(algorithm).number
        with self._tx(True) as conn:
            try:
                conn.execute(
                    "INSERT INTO zones (name, rrsig_validity, ttl_cap, ds_ttl, created, algorithm) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (zone, rrsig_validity, ttl_cap, ds_ttl, self._now(), chosen),
                )
            except sqlite3.IntegrityError as exc:
                raise ItyError(f"zone {zone} already exists") from exc
            self._check_effective_ttl(conn, zone)
            self._bump(conn)
        return zone

    def tune_zone(
        self,
        name: str,
        rrsig_validity: int | None = None,
        ttl_cap: int | None = None,
        ds_ttl: int | None = None,
        apex_types: list[str] | None = None,
        below_apex_types: list[str] | None = None,
        ttl_max: int | None = None,
        ttl_min: int | None = None,
        clear_apex_types: bool = False,
        clear_below_apex_types: bool = False,
        clear_ttl_max: bool = False,
        clear_ttl_min: bool = False,
        algorithm: int | None = None,
    ) -> None:
        zone = self.get_zone(name)
        chosen = zone.algorithm if algorithm is None else require_algorithm(algorithm).number
        rrsig = zone.rrsig_validity if rrsig_validity is None else rrsig_validity
        ttl = zone.ttl_cap if ttl_cap is None else ttl_cap
        parent = zone.ds_ttl if ds_ttl is None else ds_ttl
        check_timings(rrsig, ttl, parent)
        _reject_both(clear_apex_types, apex_types is not None, "apex types")
        _reject_both(clear_below_apex_types, below_apex_types is not None, "below-apex types")
        _reject_both(clear_ttl_max, ttl_max is not None, "ttl max")
        _reject_both(clear_ttl_min, ttl_min is not None, "ttl min")
        apex = None if clear_apex_types else (
            format_type_list(apex_types) if apex_types is not None else zone.apex_types)
        below = None if clear_below_apex_types else (
            format_type_list(below_apex_types) if below_apex_types is not None else zone.below_apex_types)
        maximum = None if clear_ttl_max else (ttl_max if ttl_max is not None else zone.ttl_max)
        minimum = None if clear_ttl_min else (ttl_min if ttl_min is not None else zone.ttl_min)
        _check_ttl_number(maximum, "ttl max")
        _check_ttl_number(minimum, "ttl min")
        with self._tx(True) as conn:
            if chosen != zone.algorithm:
                zone_id = self._zone_id(conn, zone.name)
                existing = conn.execute("SELECT COUNT(*) AS n FROM keys WHERE zone_id = ?", (zone_id, )).fetchone()
                if existing["n"]:
                    raise ItyError(f"{zone.name} already has keys; KSK and ZSK stay on algorithm {zone.algorithm}")
            conn.execute(
                "UPDATE zones SET rrsig_validity = ?, ttl_cap = ?, ds_ttl = ?, apex_types = ?, "
                "below_apex_types = ?, ttl_max = ?, ttl_min = ?, algorithm = ? WHERE name = ?",
                (rrsig, ttl, parent, apex, below, maximum, minimum, chosen, zone.name),
            )
            self._check_effective_ttl(conn, zone.name)
            self._bump(conn)

    def remove_zone(self, name: str) -> None:
        zone = canonical_zone(name)
        with self._tx(True) as conn:
            cursor = conn.execute("DELETE FROM zones WHERE name = ?", (zone, ))
            if cursor.rowcount == 0:
                raise ItyError(f"no zone {zone}")
            self._bump(conn)

    def list_zones(self) -> list[Zone]:
        with self._tx(False) as conn:
            rows = conn.execute(f"SELECT {_ZONE_COLUMNS} FROM zones ORDER BY name").fetchall()
        return [_zone(row) for row in rows]

    def get_zone(self, name: str) -> Zone:
        zone = canonical_zone(name)
        with self._tx(False) as conn:
            row = conn.execute(
                f"SELECT {_ZONE_COLUMNS} FROM zones WHERE name = ?",
                (zone, ),
            ).fetchone()
        if row is None:
            raise ItyError(f"no zone {zone}")
        return _zone(row)

    def add_proxy_upstream(self, ip: str, address: str, port: int = 53) -> None:
        """Add an address to the proxy's default list."""
        canonical = canonical_ip(ip)
        host = canonical_ip(address)
        port_n = _port(port)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            self._add_list_entry(
                conn,
                "SELECT COUNT(*) AS n FROM proxy_upstreams WHERE proxy_id = ?",
                (proxy_id, ),
                "INSERT INTO proxy_upstreams (proxy_id, address, port) VALUES (?, ?, ?)",
                (proxy_id, host, port_n),
                f"upstream {host}:{port_n} already exists for proxy {canonical}",
            )
            self._bump(conn)

    def remove_proxy_upstream(self, ip: str, address: str, port: int = 53) -> None:
        canonical = canonical_ip(ip)
        host = canonical_ip(address)
        port_n = _port(port)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            cursor = conn.execute(
                "DELETE FROM proxy_upstreams WHERE proxy_id = ? AND address = ? AND port = ?",
                (proxy_id, host, port_n),
            )
            if cursor.rowcount == 0:
                raise ItyError(f"no upstream {host}:{port_n} for proxy {canonical}")
            self._bump(conn)

    def clear_proxy_upstreams(self, ip: str) -> None:
        canonical = canonical_ip(ip)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            cursor = conn.execute("DELETE FROM proxy_upstreams WHERE proxy_id = ?", (proxy_id, ))
            if cursor.rowcount == 0:
                raise ItyError(f"{canonical} has no default upstream list")
            self._bump(conn)

    def list_proxy_upstreams(self, ip: str) -> list[Upstream] | None:
        """None when this proxy has no default upstream list."""
        canonical = canonical_ip(ip)
        with self._tx(False) as conn:
            self._proxy_id(conn, canonical)
            rows = self._proxy_upstream_rows(conn, canonical)
        if not rows:
            return None
        return _upstream_list(rows)

    def add_proxy_zone_upstream(self, ip: str, zone: str, address: str, port: int = 53) -> None:
        canonical = canonical_ip(ip)
        zone_name = canonical_zone(zone)
        host = canonical_ip(address)
        port_n = _port(port)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            zone_id = self._zone_id(conn, zone_name)
            self._add_list_entry(
                conn,
                "SELECT COUNT(*) AS n FROM proxy_zone_upstreams WHERE proxy_id = ? AND zone_id = ?",
                (proxy_id, zone_id),
                "INSERT INTO proxy_zone_upstreams (proxy_id, zone_id, address, port) VALUES (?, ?, ?, ?)",
                (proxy_id, zone_id, host, port_n),
                f"upstream {host}:{port_n} already exists for {zone_name} on {canonical}",
            )
            self._bump(conn)

    def remove_proxy_zone_upstream(self, ip: str, zone: str, address: str, port: int = 53) -> None:
        canonical = canonical_ip(ip)
        zone_name = canonical_zone(zone)
        host = canonical_ip(address)
        port_n = _port(port)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            zone_id = self._zone_id(conn, zone_name)
            cursor = conn.execute(
                "DELETE FROM proxy_zone_upstreams WHERE proxy_id = ? AND zone_id = ? AND address = ? AND port = ?",
                (proxy_id, zone_id, host, port_n),
            )
            if cursor.rowcount == 0:
                raise ItyError(f"no upstream {host}:{port_n} for {zone_name} on {canonical}")
            self._bump(conn)

    def clear_proxy_zone_upstreams(self, ip: str, zone: str) -> None:
        canonical = canonical_ip(ip)
        zone_name = canonical_zone(zone)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            zone_id = self._zone_id(conn, zone_name)
            cursor = conn.execute(
                "DELETE FROM proxy_zone_upstreams WHERE proxy_id = ? AND zone_id = ?",
                (proxy_id, zone_id),
            )
            if cursor.rowcount == 0:
                raise ItyError(f"{canonical} has no upstream list for {zone_name}")
            self._bump(conn)

    def list_proxy_zone_upstreams(self, ip: str) -> dict[str, list[Upstream]]:
        """Per-zone overrides, keyed by zone name."""
        canonical = canonical_ip(ip)
        with self._tx(False) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            rows = conn.execute(
                "SELECT zones.name AS name, proxy_zone_upstreams.address AS address, "
                "proxy_zone_upstreams.port AS port FROM proxy_zone_upstreams "
                "JOIN zones ON zones.id = proxy_zone_upstreams.zone_id "
                "WHERE proxy_zone_upstreams.proxy_id = ? ORDER BY zones.name, address, port",
                (proxy_id, ),
            ).fetchall()
        listed: dict[str, list[Upstream]] = {}
        for row in rows:
            listed.setdefault(row["name"], []).append(Upstream(address=row["address"], port=row["port"]))
        return listed

    def zone_resolution(self, name: str) -> list[ZoneResolution]:
        """Resolved list for every proxy assigned this zone.

        A proxy with no zone list is assigned every zone. ``serveable`` means
        the zone has an active KSK and an active ZSK. A serveable zone with an
        empty list is left out of that proxy's config.
        """
        zone_name = canonical_zone(name)
        with self._tx(False) as conn:
            zone = conn.execute("SELECT id FROM zones WHERE name = ?", (zone_name, )).fetchone()
            if zone is None:
                raise ItyError(f"no zone {zone_name}")
            serveable = self._zone_is_serveable(conn, zone["id"])
            found = []
            for proxy in conn.execute("SELECT id, ip FROM proxies ORDER BY ip").fetchall():
                if not self._proxy_serves_zone(conn, proxy["id"], zone["id"]):
                    continue
                rows = self._resolve_upstream_rows(conn, proxy["id"], zone["id"])
                found.append(
                    ZoneResolution(
                        proxy_ip=proxy["ip"],
                        upstreams=tuple(_upstream_list(rows)),
                        serveable=serveable,
                        local_copy=self._resolve_local_copy(conn, proxy["id"], zone["id"]),
                        tsig_name=self._resolve_tsig_name(conn, proxy["id"], zone["id"]),
                    ))
        return found

    def generate_keys(self, name: str) -> None:
        zone = self.get_zone(name)
        private_k, public_k = generate_key(zone.algorithm)
        private_z, public_z = generate_key(zone.algorithm)
        with self._tx(True) as conn:
            zone_id = self._zone_id(conn, zone.name)
            existing = conn.execute("SELECT COUNT(*) AS n FROM keys WHERE zone_id = ?", (zone_id, )).fetchone()
            if existing["n"]:
                raise ItyError(f"{zone.name} already has keys; use a rollover")
            now = self._now()
            self._insert_key(conn, zone_id, "ksk", KSK_FLAGS, private_k, public_k, now, signing=True)
            self._insert_key(conn, zone_id, "zsk", ZSK_FLAGS, private_z, public_z, now, signing=True)
            self._bump(conn)

    def list_keys(self, name: str) -> list[Key]:
        zone = self.get_zone(name)
        with self._tx(False) as conn:
            return self._keys(conn, self._zone_id(conn, zone.name))

    def zone_status(self, name: str) -> ZoneStatus:
        zone = self.get_zone(name)
        keys = self.list_keys(name)
        timing = Timing(zone.ttl_cap, zone.rrsig_validity, zone.ds_ttl)
        views = [key.view() for key in keys]
        return ZoneStatus(zsk=zsk_step(views, timing), ksk=ksk_step(views, timing))

    def zsk_start(self, name: str) -> None:
        self._with_zone_keys(name, lambda conn, zone, keys: self._zsk_start(conn, zone, keys))

    def zsk_switch(self, name: str, force: bool = False) -> None:
        self._with_zone_keys(name, lambda conn, zone, keys: self._zsk_switch(conn, zone, keys, force))

    def zsk_finish(self, name: str, force: bool = False) -> None:
        self._with_zone_keys(name, lambda conn, zone, keys: self._zsk_finish(conn, zone, keys, force))

    def ksk_start(self, name: str) -> None:
        self._with_zone_keys(name, lambda conn, zone, keys: self._ksk_start(conn, zone, keys))

    def ksk_ds_submitted(self, name: str, force: bool = False) -> None:
        self._with_zone_keys(name, lambda conn, zone, keys: self._ksk_ds(conn, zone, keys, force))

    def ksk_finish(self, name: str, force: bool = False) -> None:
        self._with_zone_keys(name, lambda conn, zone, keys: self._ksk_finish(conn, zone, keys, force))

    def snapshot(self, proxy_ip: str | None = None) -> tuple[int, int, dict]:
        with self._tx(False) as conn:
            generation = int(self._meta(conn, "generation", "0"))
            updated = int(self._meta(conn, "updated", "0"))
            allowed = None
            proxy_id = None
            if proxy_ip is not None:
                canonical = canonical_ip(proxy_ip)
                allowed = self._proxy_zone_ids(conn, canonical)
                proxy = conn.execute("SELECT id FROM proxies WHERE ip = ?", (canonical, )).fetchone()
                if proxy is not None:
                    proxy_id = proxy["id"]
            document = {
                "generation": generation,
                "zones": self._served_zones(conn, allowed, proxy_id),
            }
            defaults = _defaults_json(conn)
            if defaults:
                document["defaults"] = defaults
        return generation, updated, document

    def show_defaults(self) -> dict:
        with self._tx(False) as conn:
            return _defaults_row(conn)

    def set_defaults(
        self,
        apex_types: list[str] | None = None,
        below_apex_types: list[str] | None = None,
        ttl_max: int | None = None,
        ttl_min: int | None = None,
        clear_apex_types: bool = False,
        clear_below_apex_types: bool = False,
        clear_ttl_max: bool = False,
        clear_ttl_min: bool = False,
    ) -> None:
        _reject_both(clear_apex_types, apex_types is not None, "apex types")
        _reject_both(clear_below_apex_types, below_apex_types is not None, "below-apex types")
        _reject_both(clear_ttl_max, ttl_max is not None, "ttl max")
        _reject_both(clear_ttl_min, ttl_min is not None, "ttl min")
        _check_ttl_number(ttl_max, "ttl max")
        _check_ttl_number(ttl_min, "ttl min")
        with self._tx(True) as conn:
            _store_default(conn, _DEFAULT_APEX, clear_apex_types,
                           None if apex_types is None else format_type_list(apex_types))
            _store_default(conn, _DEFAULT_BELOW, clear_below_apex_types,
                           None if below_apex_types is None else format_type_list(below_apex_types))
            _store_default(conn, _DEFAULT_TTL_MAX, clear_ttl_max, None if ttl_max is None else str(ttl_max))
            _store_default(conn, _DEFAULT_TTL_MIN, clear_ttl_min, None if ttl_min is None else str(ttl_min))
            current = _defaults_row(conn)
            if current["ttl_min"] is not None and current["ttl_max"] is not None and current["ttl_min"] > current[
                    "ttl_max"]:
                raise ItyError("default ttl min must not exceed ttl max")
            for zone in conn.execute(f"SELECT {_ZONE_COLUMNS} FROM zones").fetchall():
                self._check_effective_ttl(conn, zone["name"])
            self._bump(conn)

    def proxy_zones(self, ip: str) -> list[str] | None:
        """None when the proxy serves every zone."""
        canonical = canonical_ip(ip)
        with self._tx(False) as conn:
            proxy = conn.execute("SELECT id FROM proxies WHERE ip = ?", (canonical, )).fetchone()
            if proxy is None:
                raise ItyError(f"no proxy {canonical}")
            rows = conn.execute(
                "SELECT zones.name FROM proxy_zones JOIN zones ON zones.id = proxy_zones.zone_id "
                "WHERE proxy_zones.proxy_id = ? ORDER BY zones.name",
                (proxy["id"], ),
            ).fetchall()
        if not rows:
            return None
        return [row["name"] for row in rows]

    def set_proxy_zones(self, ip: str, names: list[str]) -> None:
        """Replace the proxy's zone list. An empty list serves every zone."""
        canonical = canonical_ip(ip)
        wanted = [canonical_zone(name) for name in names]
        if len(wanted) != len(set(wanted)):
            raise ItyError("zone list repeats a name")
        with self._tx(True) as conn:
            proxy = conn.execute("SELECT id FROM proxies WHERE ip = ?", (canonical, )).fetchone()
            if proxy is None:
                raise ItyError(f"no proxy {canonical}")
            conn.execute("DELETE FROM proxy_zones WHERE proxy_id = ?", (proxy["id"], ))
            for name in wanted:
                zone = conn.execute("SELECT id FROM zones WHERE name = ?", (name, )).fetchone()
                if zone is None:
                    raise ItyError(f"no zone {name}")
                conn.execute("INSERT INTO proxy_zones (proxy_id, zone_id) VALUES (?, ?)", (proxy["id"], zone["id"]))
            self._bump(conn)

    def add_tsig_key(self, name: str, algorithm: str, secret: str) -> str:
        key_name = canonical_tsig_name(name)
        algo = check_tsig_algorithm(algorithm)
        material = check_tsig_secret(secret)
        with self._tx(True) as conn:
            try:
                conn.execute(
                    "INSERT INTO tsig_keys (name, algorithm, secret, created) VALUES (?, ?, ?, ?)",
                    (key_name, algo, material, self._now()),
                )
            except sqlite3.IntegrityError as exc:
                raise ItyError(f"tsig name {key_name} already exists") from exc
            self._bump(conn)
        return key_name

    def remove_tsig_key(self, name: str) -> None:
        key_name = canonical_tsig_name(name)
        with self._tx(True) as conn:
            row = conn.execute("SELECT id FROM tsig_keys WHERE name = ?", (key_name, )).fetchone()
            if row is None:
                raise ItyError(f"tsig name {key_name} does not exist")
            used = conn.execute("SELECT ip FROM proxies WHERE tsig_key_id = ?", (row["id"], )).fetchone()
            if used is not None:
                raise ItyError(f"tsig name {key_name} is still attached to proxy {used['ip']}")
            used_zone = conn.execute(
                "SELECT proxies.ip AS ip, zones.name AS zone FROM proxy_zone_tsig "
                "JOIN proxies ON proxies.id = proxy_zone_tsig.proxy_id "
                "JOIN zones ON zones.id = proxy_zone_tsig.zone_id "
                "WHERE proxy_zone_tsig.tsig_key_id = ?",
                (row["id"], ),
            ).fetchone()
            if used_zone is not None:
                raise ItyError(
                    f"tsig name {key_name} is still attached to {used_zone['zone']} on proxy {used_zone['ip']}")
            conn.execute("DELETE FROM tsig_keys WHERE id = ?", (row["id"], ))
            self._bump(conn)

    def list_tsig_keys(self) -> list[TsigKey]:
        with self._tx(False) as conn:
            rows = conn.execute("SELECT name, algorithm, secret, created FROM tsig_keys ORDER BY name").fetchall()
        return [
            TsigKey(name=row["name"], algorithm=row["algorithm"], secret=row["secret"], created=row["created"])
            for row in rows
        ]

    def get_tsig_key(self, name: str) -> TsigKey:
        key_name = canonical_tsig_name(name)
        with self._tx(False) as conn:
            row = conn.execute(
                "SELECT name, algorithm, secret, created FROM tsig_keys WHERE name = ?",
                (key_name, ),
            ).fetchone()
        if row is None:
            raise ItyError(f"tsig name {key_name} does not exist")
        return TsigKey(name=row["name"], algorithm=row["algorithm"], secret=row["secret"], created=row["created"])

    def set_proxy_local_copy(self, ip: str, enabled: bool) -> None:
        canonical = canonical_ip(ip)
        flag = _flag(enabled, "local_copy")
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            conn.execute("UPDATE proxies SET local_copy = ? WHERE id = ?", (flag, proxy_id))
            self._bump(conn)

    def set_proxy_zone_local_copy(self, ip: str, zone: str, enabled: bool) -> None:
        canonical = canonical_ip(ip)
        zone_name = canonical_zone(zone)
        flag = _flag(enabled, "local_copy")
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            zone_id = self._zone_id(conn, zone_name)
            conn.execute(
                "INSERT INTO proxy_zone_local_copy (proxy_id, zone_id, local_copy) VALUES (?, ?, ?) "
                "ON CONFLICT(proxy_id, zone_id) DO UPDATE SET local_copy = excluded.local_copy",
                (proxy_id, zone_id, flag),
            )
            self._bump(conn)

    def clear_proxy_zone_local_copy(self, ip: str, zone: str) -> None:
        canonical = canonical_ip(ip)
        zone_name = canonical_zone(zone)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            zone_id = self._zone_id(conn, zone_name)
            cursor = conn.execute(
                "DELETE FROM proxy_zone_local_copy WHERE proxy_id = ? AND zone_id = ?",
                (proxy_id, zone_id),
            )
            if cursor.rowcount == 0:
                raise ItyError(f"local_copy has no override for {zone_name} on proxy {canonical}")
            self._bump(conn)

    def proxy_local_copy(self, ip: str) -> bool:
        canonical = canonical_ip(ip)
        with self._tx(False) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            row = conn.execute("SELECT local_copy FROM proxies WHERE id = ?", (proxy_id, )).fetchone()
        return bool(row["local_copy"])

    def list_proxy_zone_local_copy(self, ip: str) -> dict[str, bool]:
        canonical = canonical_ip(ip)
        with self._tx(False) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            rows = conn.execute(
                "SELECT zones.name AS name, proxy_zone_local_copy.local_copy AS local_copy "
                "FROM proxy_zone_local_copy JOIN zones ON zones.id = proxy_zone_local_copy.zone_id "
                "WHERE proxy_zone_local_copy.proxy_id = ? ORDER BY zones.name",
                (proxy_id, ),
            ).fetchall()
        return {row["name"]: bool(row["local_copy"]) for row in rows}

    def set_proxy_tsig(self, ip: str, name: str) -> None:
        canonical = canonical_ip(ip)
        key_name = canonical_tsig_name(name)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            key_id = self._tsig_id(conn, key_name)
            conn.execute("UPDATE proxies SET tsig_key_id = ? WHERE id = ?", (key_id, proxy_id))
            self._bump(conn)

    def clear_proxy_tsig(self, ip: str) -> None:
        canonical = canonical_ip(ip)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            row = conn.execute("SELECT tsig_key_id FROM proxies WHERE id = ?", (proxy_id, )).fetchone()
            if row["tsig_key_id"] is None:
                raise ItyError(f"tsig is not set on proxy {canonical}")
            conn.execute("UPDATE proxies SET tsig_key_id = NULL WHERE id = ?", (proxy_id, ))
            self._bump(conn)

    def set_proxy_zone_tsig(self, ip: str, zone: str, name: str) -> None:
        canonical = canonical_ip(ip)
        zone_name = canonical_zone(zone)
        key_name = canonical_tsig_name(name)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            zone_id = self._zone_id(conn, zone_name)
            key_id = self._tsig_id(conn, key_name)
            conn.execute(
                "INSERT INTO proxy_zone_tsig (proxy_id, zone_id, tsig_key_id) VALUES (?, ?, ?) "
                "ON CONFLICT(proxy_id, zone_id) DO UPDATE SET tsig_key_id = excluded.tsig_key_id",
                (proxy_id, zone_id, key_id),
            )
            self._bump(conn)

    def clear_proxy_zone_tsig(self, ip: str, zone: str) -> None:
        canonical = canonical_ip(ip)
        zone_name = canonical_zone(zone)
        with self._tx(True) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            zone_id = self._zone_id(conn, zone_name)
            cursor = conn.execute(
                "DELETE FROM proxy_zone_tsig WHERE proxy_id = ? AND zone_id = ?",
                (proxy_id, zone_id),
            )
            if cursor.rowcount == 0:
                raise ItyError(f"tsig has no override for {zone_name} on proxy {canonical}")
            self._bump(conn)

    def list_proxy_zone_tsig(self, ip: str) -> dict[str, str]:
        canonical = canonical_ip(ip)
        with self._tx(False) as conn:
            proxy_id = self._proxy_id(conn, canonical)
            rows = conn.execute(
                "SELECT zones.name AS name, tsig_keys.name AS tsig_name FROM proxy_zone_tsig "
                "JOIN zones ON zones.id = proxy_zone_tsig.zone_id "
                "JOIN tsig_keys ON tsig_keys.id = proxy_zone_tsig.tsig_key_id "
                "WHERE proxy_zone_tsig.proxy_id = ? ORDER BY zones.name",
                (proxy_id, ),
            ).fetchall()
        return {row["name"]: row["tsig_name"] for row in rows}

    def write_nginx_map(self) -> None:
        """Write the nginx include once. Proxy changes apply on the next start."""
        if not self.nginx_map_path:
            raise ItyError("no nginx map path configured")
        proxies = [(proxy.ip, proxy.token) for proxy in self.list_proxies()]
        atomic_write(self.nginx_map_path, render_map(proxies))

    def _zsk_start(self, conn: sqlite3.Connection, zone: Zone, keys: list[Key]) -> None:
        timing = _timing(zone)
        require_step("ZSK", zsk_step([key.view() for key in keys], timing), "zsk start", self._now(), False)
        private_b, public_b = generate_key(zone.algorithm)
        self._insert_key(conn,
                         self._zone_id(conn, zone.name),
                         "zsk",
                         ZSK_FLAGS,
                         private_b,
                         public_b,
                         self._now(),
                         signing=False)

    def _zsk_switch(self, conn: sqlite3.Connection, zone: Zone, keys: list[Key], force: bool) -> None:
        timing = _timing(zone)
        views = [key.view() for key in keys]
        require_step("ZSK", zsk_step(views, timing), "zsk switch", self._now(), force)
        published = [key for key in keys if key.role == "zsk" and key.removed is None and key.published is not None]
        older, newer = _pair(published)
        now = self._now()
        conn.execute("UPDATE keys SET retired = ? WHERE id = ?", (now, older.id))
        conn.execute("UPDATE keys SET activated = ? WHERE id = ?", (now, newer.id))

    def _zsk_finish(self, conn: sqlite3.Connection, zone: Zone, keys: list[Key], force: bool) -> None:
        timing = _timing(zone)
        require_step("ZSK", zsk_step([key.view() for key in keys], timing), "zsk finish", self._now(), force)
        published = [key for key in keys if key.role == "zsk" and key.removed is None and key.published is not None]
        older, _newer = _pair(published)
        conn.execute("UPDATE keys SET removed = ? WHERE id = ?", (self._now(), older.id))

    def _ksk_start(self, conn: sqlite3.Connection, zone: Zone, keys: list[Key]) -> None:
        timing = _timing(zone)
        require_step("KSK", ksk_step([key.view() for key in keys], timing), "ksk start", self._now(), False)
        private_b, public_b = generate_key(zone.algorithm)
        self._insert_key(conn,
                         self._zone_id(conn, zone.name),
                         "ksk",
                         KSK_FLAGS,
                         private_b,
                         public_b,
                         self._now(),
                         signing=True)

    def _ksk_ds(self, conn: sqlite3.Connection, zone: Zone, keys: list[Key], force: bool) -> None:
        timing = _timing(zone)
        require_step("KSK", ksk_step([key.view() for key in keys], timing), "ksk ds-submitted", self._now(), force)
        published = [key for key in keys if key.role == "ksk" and key.removed is None and key.published is not None]
        _older, newer = _pair(published)
        conn.execute("UPDATE keys SET ds_at_parent = ? WHERE id = ?", (self._now(), newer.id))

    def _ksk_finish(self, conn: sqlite3.Connection, zone: Zone, keys: list[Key], force: bool) -> None:
        timing = _timing(zone)
        require_step("KSK", ksk_step([key.view() for key in keys], timing), "ksk finish", self._now(), force)
        published = [key for key in keys if key.role == "ksk" and key.removed is None and key.published is not None]
        older, _newer = _pair(published)
        now = self._now()
        conn.execute("UPDATE keys SET retired = ?, removed = ? WHERE id = ?", (now, now, older.id))

    def _with_zone_keys(self, name: str, fn) -> None:
        zone_name = canonical_zone(name)
        with self._tx(True) as conn:
            row = conn.execute(
                f"SELECT {_ZONE_COLUMNS} FROM zones WHERE name = ?",
                (zone_name, ),
            ).fetchone()
            if row is None:
                raise ItyError(f"no zone {zone_name}")
            zone = _zone(row)
            keys = self._keys(conn, self._zone_id(conn, zone.name))
            fn(conn, zone, keys)
            self._bump(conn)

    def _proxy_id(self, conn: sqlite3.Connection, ip: str) -> int:
        row = conn.execute("SELECT id FROM proxies WHERE ip = ?", (ip, )).fetchone()
        if row is None:
            raise ItyError(f"no proxy {ip}")
        return row["id"]

    def _add_list_entry(self, conn, count_sql, count_args, insert_sql, insert_args, duplicate: str) -> None:
        count = conn.execute(count_sql, count_args).fetchone()
        if count["n"] >= _UPSTREAM_MAX:
            raise ItyError(f"a list can hold at most {_UPSTREAM_MAX} upstreams")
        try:
            conn.execute(insert_sql, insert_args)
        except sqlite3.IntegrityError as exc:
            raise ItyError(duplicate) from exc

    def _proxy_serves_zone(self, conn: sqlite3.Connection, proxy_id: int, zone_id: int) -> bool:
        rows = conn.execute("SELECT zone_id FROM proxy_zones WHERE proxy_id = ?", (proxy_id, )).fetchall()
        if not rows:
            return True
        return any(row["zone_id"] == zone_id for row in rows)

    def _zone_is_serveable(self, conn: sqlite3.Connection, zone_id: int) -> bool:
        keys = self._keys(conn, zone_id)
        published = [key for key in keys if key.removed is None and key.published is not None]
        has_ksk = any(key.role == "ksk" and key.active for key in published)
        has_zsk = any(key.role == "zsk" and key.active for key in published)
        return has_ksk and has_zsk

    def _resolve_local_copy(self, conn: sqlite3.Connection, proxy_id: int, zone_id: int) -> bool:
        override = conn.execute(
            "SELECT local_copy FROM proxy_zone_local_copy WHERE proxy_id = ? AND zone_id = ?",
            (proxy_id, zone_id),
        ).fetchone()
        if override is not None:
            return bool(override["local_copy"])
        row = conn.execute("SELECT local_copy FROM proxies WHERE id = ?", (proxy_id, )).fetchone()
        return bool(row["local_copy"]) if row is not None else False

    def _resolve_tsig(self, conn: sqlite3.Connection, proxy_id: int, zone_id: int) -> TsigKey | None:
        override = conn.execute(
            "SELECT tsig_keys.name AS name, tsig_keys.algorithm AS algorithm, tsig_keys.secret AS secret, "
            "tsig_keys.created AS created FROM proxy_zone_tsig "
            "JOIN tsig_keys ON tsig_keys.id = proxy_zone_tsig.tsig_key_id "
            "WHERE proxy_zone_tsig.proxy_id = ? AND proxy_zone_tsig.zone_id = ?",
            (proxy_id, zone_id),
        ).fetchone()
        if override is not None:
            return TsigKey(
                name=override["name"],
                algorithm=override["algorithm"],
                secret=override["secret"],
                created=override["created"],
            )
        row = conn.execute(
            "SELECT tsig_keys.name AS name, tsig_keys.algorithm AS algorithm, tsig_keys.secret AS secret, "
            "tsig_keys.created AS created FROM proxies "
            "JOIN tsig_keys ON tsig_keys.id = proxies.tsig_key_id WHERE proxies.id = ?",
            (proxy_id, ),
        ).fetchone()
        if row is None:
            return None
        return TsigKey(name=row["name"], algorithm=row["algorithm"], secret=row["secret"], created=row["created"])

    def _resolve_tsig_name(self, conn: sqlite3.Connection, proxy_id: int, zone_id: int) -> str | None:
        key = self._resolve_tsig(conn, proxy_id, zone_id)
        return None if key is None else key.name

    def _tsig_id(self, conn: sqlite3.Connection, name: str) -> int:
        row = conn.execute("SELECT id FROM tsig_keys WHERE name = ?", (name, )).fetchone()
        if row is None:
            raise ItyError(f"tsig name {name} does not exist")
        return row["id"]

    def _resolve_upstream_rows(self, conn: sqlite3.Connection, proxy_id: int, zone_id: int):
        """Per-zone override when one is set, otherwise the proxy's default list."""
        specific = conn.execute(
            "SELECT address, port FROM proxy_zone_upstreams WHERE proxy_id = ? AND zone_id = ? ORDER BY address, port",
            (proxy_id, zone_id),
        ).fetchall()
        if specific:
            return specific
        return conn.execute(
            "SELECT address, port FROM proxy_upstreams WHERE proxy_id = ? ORDER BY address, port",
            (proxy_id, ),
        ).fetchall()

    def _proxy_upstream_rows(self, conn: sqlite3.Connection, ip: str):
        """Rows for a proxy's default list, or None when it has none.

        A missing proxy also yields None. Callers that must reject an unknown
        proxy check it themselves.
        """
        proxy = conn.execute("SELECT id FROM proxies WHERE ip = ?", (ip, )).fetchone()
        if proxy is None:
            return None
        rows = conn.execute(
            "SELECT address, port FROM proxy_upstreams WHERE proxy_id = ? ORDER BY address, port",
            (proxy["id"], ),
        ).fetchall()
        if not rows:
            return None
        return rows

    def _proxy_zone_ids(self, conn: sqlite3.Connection, ip: str) -> set[int] | None:
        proxy = conn.execute("SELECT id FROM proxies WHERE ip = ?", (ip, )).fetchone()
        if proxy is None:
            return None
        rows = conn.execute("SELECT zone_id FROM proxy_zones WHERE proxy_id = ?", (proxy["id"], )).fetchall()
        if not rows:
            return None
        return {row["zone_id"] for row in rows}

    def _served_zones(self, conn: sqlite3.Connection, allowed: set[int] | None, proxy_id: int | None) -> list[dict]:
        zones = []
        if proxy_id is None:
            return zones
        rows = conn.execute(f"SELECT id, {_ZONE_COLUMNS} FROM zones ORDER BY name").fetchall()
        for row in rows:
            if allowed is not None and row["id"] not in allowed:
                continue
            keys = self._keys(conn, row["id"])
            upstreams = self._resolve_upstream_rows(conn, proxy_id, row["id"])
            published = [key for key in keys if key.removed is None and key.published is not None]
            if not any(key.role == "ksk" and key.active for key in published):
                continue
            if not any(key.role == "zsk" and key.active for key in published):
                continue
            if not upstreams:
                continue
            algorithm = require_algorithm(row["algorithm"]).number
            for key in published:
                decode_private(key.private_b64, algorithm)
                decode_public(key.public_b64, algorithm)
            document = {
                "name": row["name"],
                "rrsig_validity": row["rrsig_validity"],
                "ttl_cap": row["ttl_cap"],
                "upstreams": [{
                    "address": item["address"],
                    "port": item["port"]
                } for item in upstreams],
                "keys": [_key_json(key, algorithm) for key in published],
            }
            if self._resolve_local_copy(conn, proxy_id, row["id"]):
                document["local_copy"] = True
            tsig = self._resolve_tsig(conn, proxy_id, row["id"])
            if tsig is not None:
                document["tsig"] = {
                    "name": tsig.name,
                    "algorithm": tsig.algorithm,
                    "secret": tsig.secret,
                }
            _put_optional(document, row)
            zones.append(document)
        return zones

    def _check_effective_ttl(self, conn: sqlite3.Connection, name: str) -> None:
        row = conn.execute(f"SELECT {_ZONE_COLUMNS} FROM zones WHERE name = ?", (name, )).fetchone()
        defaults = _defaults_row(conn)
        maximum = row["ttl_max"]
        if maximum is None:
            maximum = defaults["ttl_max"] if defaults["ttl_max"] is not None else row["ttl_cap"]
        minimum = row["ttl_min"]
        if minimum is None:
            minimum = defaults["ttl_min"] if defaults["ttl_min"] is not None else 0
        if minimum > maximum:
            raise ItyError(f"{name} ttl min must not exceed ttl max")
        if maximum + INCEPTION_SKEW > row["rrsig_validity"]:
            raise ItyError(f"{name} ttl max plus the fixed 300s clock skew must not exceed RRSIG validity")

    def _keys(self, conn: sqlite3.Connection, zone_id: int) -> list[Key]:
        rows = conn.execute(
            "SELECT id, role, flags, private_b64, public_b64, created, published, activated, "
            "retired, removed, ds_at_parent FROM keys WHERE zone_id = ? ORDER BY created, id",
            (zone_id, ),
        ).fetchall()
        return [
            Key(
                id=row["id"],
                role=row["role"],
                flags=row["flags"],
                private_b64=row["private_b64"],
                public_b64=row["public_b64"],
                created=row["created"],
                published=row["published"],
                activated=row["activated"],
                retired=row["retired"],
                removed=row["removed"],
                ds_at_parent=row["ds_at_parent"],
            ) for row in rows
        ]

    def _insert_key(
        self,
        conn: sqlite3.Connection,
        zone_id: int,
        role: str,
        flags: int,
        private_b64: str,
        public_b64: str,
        now: int,
        signing: bool,
    ) -> None:
        conn.execute(
            "INSERT INTO keys (zone_id, role, flags, private_b64, public_b64, created, published, activated) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (zone_id, role, flags, private_b64, public_b64, now, now, now if signing else None),
        )

    def _zone_id(self, conn: sqlite3.Connection, name: str) -> int:
        row = conn.execute("SELECT id FROM zones WHERE name = ?", (name, )).fetchone()
        if row is None:
            raise ItyError(f"no zone {name}")
        return row["id"]

    def _bump(self, conn: sqlite3.Connection) -> None:
        generation = int(self._meta(conn, "generation", "0")) + 1
        self._set_meta(conn, "generation", str(generation))
        self._set_meta(conn, "updated", str(self._now()))

    def _now(self) -> int:
        return int(self.now())

    def _bootstrap(self) -> None:
        conn = sqlite3.connect(self.path, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.executescript(_SCHEMA)
            found = conn.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
            if found is None:
                self._set_meta(conn, "schema", "6")
                self._set_meta(conn, "generation", "0")
                self._set_meta(conn, "updated", "0")
            else:
                version = found["value"]
                if version == "1":
                    conn.execute("ALTER TABLE zones ADD COLUMN apex_types TEXT")
                    conn.execute("ALTER TABLE zones ADD COLUMN below_apex_types TEXT")
                    conn.execute("ALTER TABLE zones ADD COLUMN ttl_max INTEGER")
                    conn.execute("ALTER TABLE zones ADD COLUMN ttl_min INTEGER")
                    conn.execute("DROP TABLE IF EXISTS upstreams")
                    _migrate_algorithm(conn)
                    version = "5"
                elif version in ("2", "3"):
                    conn.execute("DROP TABLE IF EXISTS upstreams")
                    _migrate_algorithm(conn)
                    version = "5"
                elif version == "4":
                    _migrate_algorithm(conn)
                    version = "5"
                if version == "5":
                    _migrate_local_copy(conn)
                    self._set_meta(conn, "schema", "6")
                elif version != "6":
                    raise ItyError(f"unsupported database schema {found['value']}")
        finally:
            conn.close()

    @staticmethod
    def _meta(conn: sqlite3.Connection, key: str, default: str) -> str:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key, )).fetchone()
        return default if row is None else row["value"]

    @staticmethod
    def _set_meta(conn: sqlite3.Connection, key: str, value: str) -> None:
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    @contextmanager
    def _tx(self, write: bool):
        conn = sqlite3.connect(self.path, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                yield conn
            except Exception:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")
        finally:
            conn.close()


def check_timings(rrsig_validity: int, ttl_cap: int, ds_ttl: int) -> None:
    if not RRSIG_MIN <= rrsig_validity <= RRSIG_MAX:
        raise ItyError(f"rrsig validity must be {RRSIG_MIN}-{RRSIG_MAX} seconds")
    if not TTL_MIN <= ttl_cap <= TTL_MAX:
        raise ItyError(f"ttl cap must be {TTL_MIN}-{TTL_MAX} seconds")
    if not DS_TTL_MIN <= ds_ttl <= DS_TTL_MAX:
        raise ItyError(f"parent DS TTL must be {DS_TTL_MIN}-{DS_TTL_MAX} seconds")
    if ttl_cap + INCEPTION_SKEW > rrsig_validity:
        raise ItyError("ttl cap plus the fixed 300s clock skew must not exceed RRSIG validity")


def _upstream_list(rows) -> list[Upstream]:
    return [Upstream(address=row["address"], port=row["port"]) for row in rows]


def _port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ItyError("port must be 1-65535")
    return port


def _timing(zone: Zone) -> Timing:
    return Timing(ttl_cap=zone.ttl_cap, rrsig_validity=zone.rrsig_validity, ds_ttl=zone.ds_ttl)


def _migrate_algorithm(conn: sqlite3.Connection) -> None:
    """Add the per-zone algorithm. A zone that already has keys keeps P-384."""
    conn.execute("ALTER TABLE zones ADD COLUMN algorithm INTEGER NOT NULL DEFAULT 13 "
                 "CHECK (algorithm IN (13, 14))")
    conn.execute("UPDATE zones SET algorithm = 14 WHERE id IN (SELECT DISTINCT zone_id FROM keys)")


def _migrate_local_copy(conn: sqlite3.Connection) -> None:
    """Add local_copy, TSIG keys, and per-zone overrides. Existing rows stay off."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS tsig_keys (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            algorithm TEXT NOT NULL,
            secret TEXT NOT NULL,
            created INTEGER NOT NULL
        )
        """)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(proxies)").fetchall()}
    if "local_copy" not in columns:
        conn.execute("ALTER TABLE proxies ADD COLUMN local_copy INTEGER NOT NULL DEFAULT 0 "
                     "CHECK (local_copy IN (0, 1))")
    if "tsig_key_id" not in columns:
        conn.execute("ALTER TABLE proxies ADD COLUMN tsig_key_id INTEGER REFERENCES tsig_keys(id)")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS proxy_zone_local_copy (
            proxy_id INTEGER NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
            zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
            local_copy INTEGER NOT NULL CHECK (local_copy IN (0, 1)),
            PRIMARY KEY (proxy_id, zone_id)
        )
        """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS proxy_zone_tsig (
            proxy_id INTEGER NOT NULL REFERENCES proxies(id) ON DELETE CASCADE,
            zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
            tsig_key_id INTEGER NOT NULL REFERENCES tsig_keys(id),
            PRIMARY KEY (proxy_id, zone_id)
        )
        """)


def _proxy(row: sqlite3.Row) -> Proxy:
    return Proxy(
        ip=row["ip"],
        token=row["token"],
        created=row["created"],
        local_copy=bool(row["local_copy"]),
        tsig_name=row["tsig_name"],
    )


def _flag(value: bool, field: str) -> int:
    if not isinstance(value, bool):
        raise ItyError(f"{field} must be on or off")
    return 1 if value else 0


def _zone(row: sqlite3.Row) -> Zone:
    algorithm = require_algorithm(row["algorithm"]).number
    return Zone(
        name=row["name"],
        rrsig_validity=row["rrsig_validity"],
        ttl_cap=row["ttl_cap"],
        ds_ttl=row["ds_ttl"],
        created=row["created"],
        algorithm=algorithm,
        apex_types=row["apex_types"],
        below_apex_types=row["below_apex_types"],
        ttl_max=row["ttl_max"],
        ttl_min=row["ttl_min"],
    )


def _reject_both(clearing: bool, setting: bool, label: str) -> None:
    if clearing and setting:
        raise ItyError(f"cannot set and clear {label} together")


def _check_ttl_number(value: int | None, label: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= TTL_MAX:
        raise ItyError(f"{label} must be 0-{TTL_MAX} seconds")


def _optional_meta(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key, )).fetchone()
    if row is None:
        return None
    return row["value"]


def _store_default(conn: sqlite3.Connection, key: str, clear: bool, value: str | None) -> None:
    if clear:
        conn.execute("DELETE FROM meta WHERE key = ?", (key, ))
        return
    if value is None:
        return
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


def _defaults_json(conn: sqlite3.Connection) -> dict:
    row = _defaults_row(conn)
    document = {}
    apex = _types_out(row["apex_types"])
    below = _types_out(row["below_apex_types"])
    if apex is not None:
        document["apex_types"] = apex
    if below is not None:
        document["below_apex_types"] = below
    if row["ttl_max"] is not None:
        document["ttl_max"] = row["ttl_max"]
    if row["ttl_min"] is not None:
        document["ttl_min"] = row["ttl_min"]
    return document


def _defaults_row(conn: sqlite3.Connection) -> dict:
    apex = _optional_meta(conn, _DEFAULT_APEX)
    below = _optional_meta(conn, _DEFAULT_BELOW)
    maximum = _optional_meta(conn, _DEFAULT_TTL_MAX)
    minimum = _optional_meta(conn, _DEFAULT_TTL_MIN)
    return {
        "apex_types": apex,
        "below_apex_types": below,
        "ttl_max": None if maximum is None else int(maximum),
        "ttl_min": None if minimum is None else int(minimum),
    }


def _types_out(stored: str | None) -> list[str] | None:
    if stored is None:
        return None
    if stored == "":
        return []
    return stored.split(",")


def _put_optional(document: dict, row: sqlite3.Row) -> None:
    apex = _types_out(row["apex_types"])
    below = _types_out(row["below_apex_types"])
    if apex is not None:
        document["apex_types"] = apex
    if below is not None:
        document["below_apex_types"] = below
    if row["ttl_max"] is not None:
        document["ttl_max"] = row["ttl_max"]
    if row["ttl_min"] is not None:
        document["ttl_min"] = row["ttl_min"]


def _pair(keys: list[Key]) -> tuple[Key, Key]:
    ordered = sorted(keys, key=lambda key: (key.created, key.id))
    return ordered[0], ordered[1]


def _key_json(key: Key, algorithm: int) -> dict:
    return {
        "role": key.role,
        "active": key.active,
        "flags": key.flags,
        "algorithm": algorithm,
        "private": key.private_b64,
        "public": key.public_b64,
        "created": key.created,
        "published": key.published,
        "activated": key.activated,
        "retired": key.retired,
        "removed": key.removed,
    }
