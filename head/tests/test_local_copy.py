import base64
import sqlite3

import pytest

from ity.cli import main
from ity.errors import ItyError
from ity.store import Store
from tests.conftest import serveable

SECRET = base64.b64encode(b"secret-value-for-tests").decode("ascii")


def test_local_copy_defaults_are_omitted(store):
    serveable(store)
    _generation, _updated, document = store.snapshot("203.0.113.10")
    zone = document["zones"][0]
    assert "local_copy" not in zone
    assert "tsig" not in zone
    assert store.proxy_local_copy("203.0.113.10") is False


def test_proxy_and_zone_local_copy_resolution(store):
    serveable(store)
    store.add_zone("other.example")
    store.generate_keys("other.example")
    store.set_proxy_local_copy("203.0.113.10", True)
    _generation, _updated, document = store.snapshot("203.0.113.10")
    by_name = {zone["name"]: zone for zone in document["zones"]}
    assert by_name["example.com."]["local_copy"] is True
    assert by_name["other.example."]["local_copy"] is True

    store.set_proxy_zone_local_copy("203.0.113.10", "example.com", False)
    _generation, _updated, document = store.snapshot("203.0.113.10")
    by_name = {zone["name"]: zone for zone in document["zones"]}
    assert "local_copy" not in by_name["example.com."]
    assert by_name["other.example."]["local_copy"] is True

    store.set_proxy_local_copy("203.0.113.10", False)
    store.set_proxy_zone_local_copy("203.0.113.10", "example.com", True)
    _generation, _updated, document = store.snapshot("203.0.113.10")
    by_name = {zone["name"]: zone for zone in document["zones"]}
    assert by_name["example.com."]["local_copy"] is True
    assert "local_copy" not in by_name["other.example."]

    store.clear_proxy_zone_local_copy("203.0.113.10", "example.com")
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert "local_copy" not in document["zones"][0]


def test_tsig_is_emitted_when_attached(store):
    serveable(store)
    store.add_tsig_key("xfer.example", "hmac-sha256", SECRET)
    store.set_proxy_tsig("203.0.113.10", "xfer.example")
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert document["zones"][0]["tsig"] == {
        "name": "xfer.example.",
        "algorithm": "hmac-sha256",
        "secret": SECRET,
    }
    store.add_tsig_key("zone.example", "HMAC-SHA384", SECRET)
    store.set_proxy_zone_tsig("203.0.113.10", "example.com", "zone.example")
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert document["zones"][0]["tsig"]["name"] == "zone.example."
    assert document["zones"][0]["tsig"]["algorithm"] == "hmac-sha384"
    store.clear_proxy_zone_tsig("203.0.113.10", "example.com")
    store.clear_proxy_tsig("203.0.113.10")
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert "tsig" not in document["zones"][0]


def test_tsig_validation_names_the_field(store):
    with pytest.raises(ItyError, match="tsig name"):
        store.add_tsig_key("bad name", "hmac-sha256", SECRET)
    with pytest.raises(ItyError, match="tsig algorithm"):
        store.add_tsig_key("xfer.example", "hmac-md5", SECRET)
    with pytest.raises(ItyError, match="tsig secret"):
        store.add_tsig_key("xfer.example", "hmac-sha256", "not-base64")
    store.add_tsig_key("xfer.example", "hmac-sha512", SECRET)
    with pytest.raises(ItyError, match="tsig name"):
        store.add_tsig_key("xfer.example", "hmac-sha256", SECRET)


def test_admin_local_copy_and_tsig(store, capsys):
    serveable(store)
    assert main(["--db", store.path, "tsig", "add", "xfer.example", "hmac-sha256", SECRET]) == 0
    assert "added tsig xfer.example." in capsys.readouterr().out
    assert main(["--db", store.path, "proxy", "local-copy", "203.0.113.10", "on"]) == 0
    listed = capsys.readouterr().out
    assert "local_copy: on" in listed
    assert main(["--db", store.path, "proxy", "tsig", "203.0.113.10", "xfer.example"]) == 0
    assert "tsig: xfer.example." in capsys.readouterr().out
    assert main(["--db", store.path, "proxy", "local-copy", "203.0.113.10", "off", "--zone", "example.com"]) == 0
    assert "example.com. local_copy: off" in capsys.readouterr().out
    assert main(["--db", store.path, "proxy", "list"]) == 0
    listing = capsys.readouterr().out
    assert "local_copy: on" in listing
    assert "tsig: xfer.example." in listing
    assert main(["--db", store.path, "zone", "show", "example.com"]) == 0
    shown = capsys.readouterr().out
    assert "tsig xfer.example." in shown
    assert main(["--db", store.path, "status", "example.com"]) == 0
    status = capsys.readouterr().out
    assert "tsig xfer.example." in status
    assert main(["--db", store.path, "proxy", "local-copy", "203.0.113.10", "clear", "--zone", "example.com"]) == 0
    capsys.readouterr()
    _generation, _updated, document = store.snapshot("203.0.113.10")
    assert document["zones"][0]["local_copy"] is True
    assert main(["--db", store.path, "proxy", "local-copy", "203.0.113.10", "clear"]) == 1
    assert "local_copy clear needs --zone" in capsys.readouterr().err
    assert main(["--db", store.path, "tsig", "remove", "xfer.example"]) == 1
    assert "still attached" in capsys.readouterr().err
    assert main(["--db", store.path, "proxy", "tsig", "203.0.113.10", "clear"]) == 0
    capsys.readouterr()
    assert main(["--db", store.path, "tsig", "remove", "xfer.example"]) == 0


def test_schema_5_gains_local_copy(tmp_path):
    path = tmp_path / "schema5.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE proxies (
            id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE, token TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE zones (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, rrsig_validity INTEGER NOT NULL,
            ttl_cap INTEGER NOT NULL, ds_ttl INTEGER NOT NULL, created INTEGER NOT NULL,
            apex_types TEXT, below_apex_types TEXT, ttl_max INTEGER, ttl_min INTEGER,
            algorithm INTEGER NOT NULL DEFAULT 13);
        CREATE TABLE proxy_zones (
            proxy_id INTEGER NOT NULL, zone_id INTEGER NOT NULL, PRIMARY KEY (proxy_id, zone_id));
        CREATE TABLE proxy_upstreams (
            id INTEGER PRIMARY KEY, proxy_id INTEGER NOT NULL, address TEXT NOT NULL, port INTEGER NOT NULL);
        CREATE TABLE proxy_zone_upstreams (
            id INTEGER PRIMARY KEY, proxy_id INTEGER NOT NULL, zone_id INTEGER NOT NULL,
            address TEXT NOT NULL, port INTEGER NOT NULL);
        CREATE TABLE keys (
            id INTEGER PRIMARY KEY, zone_id INTEGER NOT NULL, role TEXT NOT NULL, flags INTEGER NOT NULL,
            private_b64 TEXT NOT NULL, public_b64 TEXT NOT NULL, created INTEGER NOT NULL, published INTEGER,
            activated INTEGER, retired INTEGER, removed INTEGER, ds_at_parent INTEGER);
        """)
    conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", [("schema", "5"), ("generation", "4"),
                                                                     ("updated", "4")])
    conn.execute("INSERT INTO proxies (ip, token, created) VALUES (?, ?, ?)", ("203.0.113.10", "token-one", 1))
    conn.execute(
        "INSERT INTO zones (name, rrsig_validity, ttl_cap, ds_ttl, created, algorithm) VALUES (?, ?, ?, ?, ?, ?)",
        ("example.com.", 7200, 300, 3600, 1, 13),
    )
    conn.execute("INSERT INTO proxy_upstreams (proxy_id, address, port) VALUES (1, '192.0.2.1', 53)")
    conn.commit()
    conn.close()
    store = Store(str(path))
    assert store.list_proxies()[0].ip == "203.0.113.10"
    assert store.list_proxies()[0].token == "token-one"
    assert store.proxy_local_copy("203.0.113.10") is False
    store.set_proxy_local_copy("203.0.113.10", True)
    assert store.proxy_local_copy("203.0.113.10") is True
    store.add_tsig_key("xfer.example", "hmac-sha256", SECRET)
    store.set_proxy_tsig("203.0.113.10", "xfer.example")
    assert store.list_proxies()[0].tsig_name == "xfer.example."
