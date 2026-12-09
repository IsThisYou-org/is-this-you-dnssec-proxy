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
    assert store.get_zone("example.com").algorithm == 13


def test_proxy_upstream_override_wins_for_one_zone(store):
    serveable(store)
    store.add_zone("bare.example")
    store.generate_keys("bare.example")
    store.add_proxy("203.0.113.11", "token-two")
    store.add_proxy_zone_upstream("203.0.113.10", "example.com", "198.51.100.8", 5300)
    _generation, _updated, document = store.snapshot("203.0.113.10")
    by_name = {zone["name"]: zone["upstreams"] for zone in document["zones"]}
    assert by_name["example.com."] == [{"address": "198.51.100.8", "port": 5300}]
    assert by_name["bare.example."] == [{"address": "192.0.2.1", "port": 53}]
    _generation, _updated, other = store.snapshot("203.0.113.11")
    assert other["zones"] == []
    gaps = [item for item in store.zone_resolution("example.com.") if item.serveable and not item.upstreams]
    assert [item.proxy_ip for item in gaps] == ["203.0.113.11"]

    store.clear_proxy_zone_upstreams("203.0.113.10", "example.com")
    _generation, _updated, restored = store.snapshot("203.0.113.10")
    assert restored["zones"][0]["upstreams"] == [{"address": "192.0.2.1", "port": 53}]
    with pytest.raises(ItyError):
        store.add_proxy_zone_upstream("203.0.113.10", "example.com", "198.51.100.8", 5300)
        store.add_proxy_zone_upstream("203.0.113.10", "example.com", "198.51.100.8", 5300)


def test_proxy_upstream_cap(store):
    serveable(store)
    for number in range(2, 9):
        store.add_proxy_upstream("203.0.113.10", f"192.0.2.{number}")
    with pytest.raises(ItyError):
        store.add_proxy_upstream("203.0.113.10", "192.0.2.20")


def test_schema_2_gains_proxy_upstreams(tmp_path):
    path = tmp_path / "schema2.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE proxies (
            id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE, token TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE zones (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, rrsig_validity INTEGER NOT NULL,
            ttl_cap INTEGER NOT NULL, ds_ttl INTEGER NOT NULL, created INTEGER NOT NULL,
            apex_types TEXT, below_apex_types TEXT, ttl_max INTEGER, ttl_min INTEGER);
        CREATE TABLE upstreams (
            id INTEGER PRIMARY KEY, zone_id INTEGER NOT NULL, address TEXT NOT NULL, port INTEGER NOT NULL);
        CREATE TABLE keys (
            id INTEGER PRIMARY KEY, zone_id INTEGER NOT NULL, role TEXT NOT NULL, flags INTEGER NOT NULL,
            private_b64 TEXT NOT NULL, public_b64 TEXT NOT NULL, created INTEGER NOT NULL, published INTEGER,
            activated INTEGER, retired INTEGER, removed INTEGER, ds_at_parent INTEGER);
        """)
    conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", [("schema", "2"), ("generation", "1"),
                                                                     ("updated", "1")])
    conn.commit()
    conn.close()
    store = Store(str(path))
    store.add_proxy("203.0.113.10", "token-one")
    store.add_proxy_upstream("203.0.113.10", "192.0.2.8")
    listed = store.list_proxy_upstreams("203.0.113.10")
    assert len(listed) == 1
    assert listed[0].address == "192.0.2.8"
    assert listed[0].port == 53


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
    assert main(["--db", store.path, "proxy", "upstream", "add", "203.0.113.10", "198.51.100.8", "5300"]) == 0
    assert "198.51.100.8:5300" in capsys.readouterr().out
    assert main(["--db", store.path, "proxy", "list"]) == 0
    listing = capsys.readouterr().out
    assert "198.51.100.8:5300" in listing
    assert main(["--db", store.path, "proxy", "upstream", "clear", "203.0.113.10"]) == 0
    cleared = capsys.readouterr().out
    assert "default upstreams: (none)" in cleared
    assert "example.com.: no upstreams" in cleared
    assert main(["--db", store.path, "proxy", "upstream", "clear", "203.0.113.10"]) == 1
