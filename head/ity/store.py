"""SQLite state for proxies, zones, upstreams, and zone keys."""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass

from ity.errors import ItyError
from ity.keys import DNSSEC, KSK_FLAGS, ZSK_FLAGS, generate_key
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

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS proxies (
    id INTEGER PRIMARY KEY,
    ip TEXT NOT NULL UNIQUE,
    token TEXT NOT NULL,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS zones (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    rrsig_validity INTEGER NOT NULL,
    ttl_cap INTEGER NOT NULL,
    ds_ttl INTEGER NOT NULL,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS upstreams (
    id INTEGER PRIMARY KEY,
    zone_id INTEGER NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    port INTEGER NOT NULL,
    UNIQUE (zone_id, address, port)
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


@dataclass(frozen=True)
class Zone:
    name: str
    rrsig_validity: int
    ttl_cap: int
    ds_ttl: int
    created: int


@dataclass(frozen=True)
class Upstream:
    address: str
    port: int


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
            rows = conn.execute("SELECT ip, token, created FROM proxies ORDER BY ip").fetchall()
        return [Proxy(ip=row["ip"], token=row["token"], created=row["created"]) for row in rows]

    def proxy_by_ip(self, ip: str) -> Proxy | None:
        canonical = canonical_ip(ip)
        with self._tx(False) as conn:
            row = conn.execute("SELECT ip, token, created FROM proxies WHERE ip = ?", (canonical, )).fetchone()
        if row is None:
            return None
        return Proxy(ip=row["ip"], token=row["token"], created=row["created"])

    def add_zone(
        self,
        name: str,
        rrsig_validity: int = DEFAULT_RRSIG_VALIDITY,
        ttl_cap: int = DEFAULT_TTL_CAP,
        ds_ttl: int = DEFAULT_DS_TTL,
    ) -> str:
        zone = canonical_zone(name)
        check_timings(rrsig_validity, ttl_cap, ds_ttl)
        with self._tx(True) as conn:
            try:
                conn.execute(
                    "INSERT INTO zones (name, rrsig_validity, ttl_cap, ds_ttl, created) VALUES (?, ?, ?, ?, ?)",
                    (zone, rrsig_validity, ttl_cap, ds_ttl, self._now()),
                )
            except sqlite3.IntegrityError as exc:
                raise ItyError(f"zone {zone} already exists") from exc
            self._bump(conn)
        return zone

    def tune_zone(
        self,
        name: str,
        rrsig_validity: int | None = None,
        ttl_cap: int | None = None,
        ds_ttl: int | None = None,
    ) -> None:
        zone = self.get_zone(name)
        rrsig = zone.rrsig_validity if rrsig_validity is None else rrsig_validity
        ttl = zone.ttl_cap if ttl_cap is None else ttl_cap
        parent = zone.ds_ttl if ds_ttl is None else ds_ttl
        check_timings(rrsig, ttl, parent)
        with self._tx(True) as conn:
            conn.execute(
                "UPDATE zones SET rrsig_validity = ?, ttl_cap = ?, ds_ttl = ? WHERE name = ?",
                (rrsig, ttl, parent, zone.name),
            )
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
            rows = conn.execute(
                "SELECT name, rrsig_validity, ttl_cap, ds_ttl, created FROM zones ORDER BY name").fetchall()
        return [_zone(row) for row in rows]

    def get_zone(self, name: str) -> Zone:
        zone = canonical_zone(name)
        with self._tx(False) as conn:
            row = conn.execute(
                "SELECT name, rrsig_validity, ttl_cap, ds_ttl, created FROM zones WHERE name = ?",
                (zone, ),
            ).fetchone()
        if row is None:
            raise ItyError(f"no zone {zone}")
        return _zone(row)

    def add_upstream(self, name: str, address: str, port: int = 53) -> None:
        zone = self.get_zone(name)
        ip = canonical_ip(address)
        port_n = _port(port)
        with self._tx(True) as conn:
            zone_id = self._zone_id(conn, zone.name)
            try:
                conn.execute(
                    "INSERT INTO upstreams (zone_id, address, port) VALUES (?, ?, ?)",
                    (zone_id, ip, port_n),
                )
            except sqlite3.IntegrityError as exc:
                raise ItyError(f"upstream {ip}:{port_n} already exists for {zone.name}") from exc
            self._bump(conn)

    def remove_upstream(self, name: str, address: str, port: int = 53) -> None:
        zone = self.get_zone(name)
        ip = canonical_ip(address)
        port_n = _port(port)
        with self._tx(True) as conn:
            zone_id = self._zone_id(conn, zone.name)
            cursor = conn.execute(
                "DELETE FROM upstreams WHERE zone_id = ? AND address = ? AND port = ?",
                (zone_id, ip, port_n),
            )
            if cursor.rowcount == 0:
                raise ItyError(f"no upstream {ip}:{port_n} for {zone.name}")
            self._bump(conn)

    def list_upstreams(self, name: str) -> list[Upstream]:
        zone = self.get_zone(name)
        with self._tx(False) as conn:
            rows = conn.execute(
                "SELECT address, port FROM upstreams WHERE zone_id = ? ORDER BY address, port",
                (self._zone_id(conn, zone.name), ),
            ).fetchall()
        return [Upstream(address=row["address"], port=row["port"]) for row in rows]

    def generate_keys(self, name: str) -> None:
        zone = self.get_zone(name)
        private_k, public_k = generate_key()
        private_z, public_z = generate_key()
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

    def snapshot(self) -> tuple[int, int, dict]:
        with self._tx(False) as conn:
            generation = int(self._meta(conn, "generation", "0"))
            updated = int(self._meta(conn, "updated", "0"))
            document = {"generation": generation, "zones": self._served_zones(conn)}
        return generation, updated, document

    def write_nginx_map(self) -> None:
        """Write the nginx include once. Proxy changes apply on the next start."""
        if not self.nginx_map_path:
            raise ItyError("no nginx map path configured")
        proxies = [(proxy.ip, proxy.token) for proxy in self.list_proxies()]
        atomic_write(self.nginx_map_path, render_map(proxies))

    def _zsk_start(self, conn: sqlite3.Connection, zone: Zone, keys: list[Key]) -> None:
        timing = _timing(zone)
        require_step("ZSK", zsk_step([key.view() for key in keys], timing), "zsk start", self._now(), False)
        private_b, public_b = generate_key()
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
        private_b, public_b = generate_key()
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
                "SELECT name, rrsig_validity, ttl_cap, ds_ttl, created FROM zones WHERE name = ?",
                (zone_name, ),
            ).fetchone()
            if row is None:
                raise ItyError(f"no zone {zone_name}")
            zone = _zone(row)
            keys = self._keys(conn, self._zone_id(conn, zone.name))
            fn(conn, zone, keys)
            self._bump(conn)

    def _served_zones(self, conn: sqlite3.Connection) -> list[dict]:
        zones = []
        rows = conn.execute("SELECT id, name, rrsig_validity, ttl_cap FROM zones ORDER BY name").fetchall()
        for row in rows:
            keys = self._keys(conn, row["id"])
            upstreams = conn.execute(
                "SELECT address, port FROM upstreams WHERE zone_id = ? ORDER BY address, port",
                (row["id"], ),
            ).fetchall()
            published = [key for key in keys if key.removed is None and key.published is not None]
            if not any(key.role == "ksk" and key.active for key in published):
                continue
            if not any(key.role == "zsk" and key.active for key in published):
                continue
            if not upstreams:
                continue
            zones.append({
                "name": row["name"],
                "rrsig_validity": row["rrsig_validity"],
                "ttl_cap": row["ttl_cap"],
                "upstreams": [{
                    "address": item["address"],
                    "port": item["port"]
                } for item in upstreams],
                "keys": [_key_json(key) for key in published],
            })
        return zones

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
                self._set_meta(conn, "schema", "1")
                self._set_meta(conn, "generation", "0")
                self._set_meta(conn, "updated", "0")
            elif found["value"] != "1":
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


def _port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ItyError("port must be 1-65535")
    return port


def _timing(zone: Zone) -> Timing:
    return Timing(ttl_cap=zone.ttl_cap, rrsig_validity=zone.rrsig_validity, ds_ttl=zone.ds_ttl)


def _zone(row: sqlite3.Row) -> Zone:
    return Zone(
        name=row["name"],
        rrsig_validity=row["rrsig_validity"],
        ttl_cap=row["ttl_cap"],
        ds_ttl=row["ds_ttl"],
        created=row["created"],
    )


def _pair(keys: list[Key]) -> tuple[Key, Key]:
    ordered = sorted(keys, key=lambda key: (key.created, key.id))
    return ordered[0], ordered[1]


def _key_json(key: Key) -> dict:
    return {
        "role": key.role,
        "active": key.active,
        "flags": key.flags,
        "algorithm": DNSSEC.number,
        "private": key.private_b64,
        "public": key.public_b64,
        "created": key.created,
        "published": key.published,
        "activated": key.activated,
        "retired": key.retired,
        "removed": key.removed,
    }
