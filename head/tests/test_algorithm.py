import base64
import sqlite3

import pytest

from ity.errors import ItyError
from ity.store import Store
from tests.conftest import serveable


def test_new_zone_defaults_to_algorithm_13(store):
    store.add_zone("example.com")
    assert store.get_zone("example.com").algorithm == 13


def test_each_zone_keeps_its_own_algorithm(store):
    store.add_proxy("203.0.113.10", "token-one")
    store.add_proxy_upstream("203.0.113.10", "192.0.2.1")
    store.add_zone("one.example")
    store.add_zone("two.example", algorithm=14)
    store.generate_keys("one.example")
    store.generate_keys("two.example")
    _generation, _updated, document = store.snapshot("203.0.113.10")
    by_name = {zone["name"]: zone for zone in document["zones"]}
    one = by_name["one.example."]["keys"]
    two = by_name["two.example."]["keys"]
    assert {key["role"] for key in one} == {"ksk", "zsk"}
    assert all(key["algorithm"] == 13 for key in one)
    assert all(len(base64.b64decode(key["public"])) == 64 for key in one)
    assert all(len(base64.b64decode(key["private"])) == 32 for key in one)
    assert all(key["algorithm"] == 14 for key in two)
    assert all(len(base64.b64decode(key["public"])) == 96 for key in two)
    assert all(len(base64.b64decode(key["private"])) == 48 for key in two)


def test_other_algorithms_are_rejected(store):
    with pytest.raises(ItyError, match="13 or 14"):
        store.add_zone("example.com", algorithm=15)
    with pytest.raises(ItyError, match="13 or 14"):
        store.add_zone("example.com", algorithm=True)
    store.add_zone("example.com")
    with pytest.raises(ItyError, match="13 or 14"):
        store.tune_zone("example.com", algorithm=12)


def test_algorithm_can_change_only_before_keys_exist(store):
    store.add_zone("example.com")
    store.tune_zone("example.com", algorithm=14)
    assert store.get_zone("example.com").algorithm == 14
    store.add_proxy("203.0.113.10", "token-one")
    store.add_proxy_upstream("203.0.113.10", "192.0.2.1")
    store.generate_keys("example.com")
    with pytest.raises(ItyError, match="stay on algorithm 14"):
        store.tune_zone("example.com", algorithm=13)
    store.tune_zone("example.com", algorithm=14)
    store.zsk_start("example.com")
    _generation, _updated, document = store.snapshot("203.0.113.10")
    keys = document["zones"][0]["keys"]
    assert len(keys) == 3
    assert all(key["algorithm"] == 14 for key in keys)
    assert all(len(base64.b64decode(key["public"])) == 96 for key in keys)


def test_schema_4_keeps_algorithm_14_for_zones_that_have_keys(tmp_path):
    path = tmp_path / "schema4.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE proxies (
            id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE, token TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE zones (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, rrsig_validity INTEGER NOT NULL,
            ttl_cap INTEGER NOT NULL, ds_ttl INTEGER NOT NULL, created INTEGER NOT NULL,
            apex_types TEXT, below_apex_types TEXT, ttl_max INTEGER, ttl_min INTEGER);
        CREATE TABLE keys (
            id INTEGER PRIMARY KEY, zone_id INTEGER NOT NULL, role TEXT NOT NULL, flags INTEGER NOT NULL,
            private_b64 TEXT NOT NULL, public_b64 TEXT NOT NULL, created INTEGER NOT NULL, published INTEGER,
            activated INTEGER, retired INTEGER, removed INTEGER, ds_at_parent INTEGER);
        """)
    conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", [("schema", "4"), ("generation", "2"),
                                                                     ("updated", "2")])
    conn.execute("INSERT INTO zones (name, rrsig_validity, ttl_cap, ds_ttl, created) VALUES (?, ?, ?, ?, ?)",
                 ("keyed.example.", 7200, 300, 3600, 1))
    conn.execute("INSERT INTO zones (name, rrsig_validity, ttl_cap, ds_ttl, created) VALUES (?, ?, ?, ?, ?)",
                 ("empty.example.", 7200, 300, 3600, 1))
    conn.execute("INSERT INTO keys (zone_id, role, flags, private_b64, public_b64, created, published, activated) "
                 "VALUES (1, 'zsk', 256, 'abc', 'def', 1, 1, 1)")
    conn.commit()
    conn.close()
    store = Store(str(path))
    assert store.get_zone("keyed.example").algorithm == 14
    assert store.get_zone("empty.example").algorithm == 13


def test_bad_stored_algorithm_fails_when_the_zone_is_loaded(tmp_path):
    path = tmp_path / "bad.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE zones (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, rrsig_validity INTEGER NOT NULL,
            ttl_cap INTEGER NOT NULL, ds_ttl INTEGER NOT NULL, created INTEGER NOT NULL,
            apex_types TEXT, below_apex_types TEXT, ttl_max INTEGER, ttl_min INTEGER,
            algorithm INTEGER NOT NULL);
        """)
    conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", [("schema", "5"), ("generation", "1"),
                                                                     ("updated", "1")])
    conn.execute(
        "INSERT INTO zones (name, rrsig_validity, ttl_cap, ds_ttl, created, algorithm) VALUES (?, ?, ?, ?, ?, ?)",
        ("example.com.", 7200, 300, 3600, 1, 15),
    )
    conn.commit()
    conn.close()
    store = Store(str(path))
    with pytest.raises(ItyError, match="13 or 14"):
        store.get_zone("example.com")
    with pytest.raises(ItyError, match="13 or 14"):
        store.list_zones()


def test_serveable_fixture_uses_the_default(store):
    serveable(store)
    assert store.get_zone("example.com").algorithm == 13
