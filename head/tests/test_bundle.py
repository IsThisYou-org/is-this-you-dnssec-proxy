import sqlite3

import pytest

from ity.cli import main
from ity.errors import ItyError
from ity.rrtypes import canonical_type, parse_type_list
from ity.store import Store
from tests.conftest import serveable


def test_type_names():
    assert parse_type_list("txt, cname, TYPE15") == ["TXT", "CNAME", "MX"]
    assert parse_type_list("") == []
    assert canonical_type("type16") == "TXT"
    with pytest.raises(ItyError):
        parse_type_list("TXT,TXT")
    with pytest.raises(ItyError):
        parse_type_list("ANY")
    with pytest.raises(ItyError):
        parse_type_list("TYPE41")


def test_bundle_overrides_and_zone_list(store):
    serveable(store)
    store.add_zone("other.example")
    store.add_upstream("other.example", "192.0.2.2")
    store.generate_keys("other.example")
    store.set_defaults(below_apex_types=["TXT"], ttl_max=120)
    store.tune_zone("example.com", apex_types=["SOA", "NS", "TXT"], ttl_min=40)
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert [zone["name"] for zone in document["zones"]] == ["example.com.", "other.example."]
    assert document["defaults"] == {"below_apex_types": ["TXT"], "ttl_max": 120}
    example = document["zones"][0]
    assert example["apex_types"] == ["SOA", "NS", "TXT"]
    assert "below_apex_types" not in example
    assert example["ttl_min"] == 40
    assert "ttl_max" not in example

    store.tune_zone("example.com", apex_types=[])
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert document["zones"][0]["apex_types"] == []

    store.set_proxy_zones("203.0.113.10", ["other.example"])
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert [zone["name"] for zone in document["zones"]] == ["other.example."]
    assert store.proxy_zones("203.0.113.10") == ["other.example."]
    store.set_proxy_zones("203.0.113.10", [])
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert len(document["zones"]) == 2
    assert store.proxy_zones("203.0.113.10") is None


def test_ttl_bounds_are_checked(store):
    serveable(store)
    with pytest.raises(ItyError):
        store.set_defaults(ttl_max=8000)
    with pytest.raises(ItyError):
        store.tune_zone("example.com", ttl_min=400, ttl_max=100)


def test_schema_1_gains_the_new_columns(tmp_path):
    path = tmp_path / "old.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE proxies (
            id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE, token TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE zones (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, rrsig_validity INTEGER NOT NULL,
            ttl_cap INTEGER NOT NULL, ds_ttl INTEGER NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE upstreams (
            id INTEGER PRIMARY KEY, zone_id INTEGER NOT NULL, address TEXT NOT NULL, port INTEGER NOT NULL);
        CREATE TABLE keys (
            id INTEGER PRIMARY KEY, zone_id INTEGER NOT NULL, role TEXT NOT NULL, flags INTEGER NOT NULL,
            private_b64 TEXT NOT NULL, public_b64 TEXT NOT NULL, created INTEGER NOT NULL, published INTEGER,
            activated INTEGER, retired INTEGER, removed INTEGER, ds_at_parent INTEGER);
        """)
    conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", [("schema", "1"), ("generation", "3"),
                                                                     ("updated", "4")])
    conn.commit()
    conn.close()
    store = Store(str(path))
    store.add_zone("example.com")
    assert store.get_zone("example.com").apex_types is None
    assert store.get_zone("example.com").ttl_max is None


def test_admin_commands(store, capsys):
    serveable(store)
    assert main(["--db", store.path, "defaults", "set", "--below-apex-types", "TXT,CNAME", "--ttl-max", "100"]) == 0
    assert "below_apex_types: TXT,CNAME" in capsys.readouterr().out
    assert main(["--db", store.path, "zone", "tune", "example.com", "--apex-types", "SOA,NS", "--ttl-min", "30"]) == 0
    assert main(["--db", store.path, "proxy", "zones", "203.0.113.10", "example.com"]) == 0
    assert "serves example.com." in capsys.readouterr().out
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert [zone["name"] for zone in document["zones"]] == ["example.com."]
    assert document["zones"][0]["apex_types"] == ["SOA", "NS"]
    assert document["defaults"]["ttl_max"] == 100
