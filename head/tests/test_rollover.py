import sqlite3

import pytest

from ity.errors import ItyError, TooEarly
from tests.conftest import serveable


def test_zsk_prepublish_uses_timestamps(store, clock):
    serveable(store)
    started = clock.t
    store.zsk_start("example.com")
    status = store.zone_status("example.com")
    assert status.zsk.phase == "prepublish"
    assert status.zsk.next_command == "zsk switch"
    assert status.zsk.earliest == started + 300
    assert status.zsk.ready(clock.t) is False

    with pytest.raises(TooEarly) as caught:
        store.zsk_switch("example.com")
    assert caught.value.earliest == started + 300
    assert caught.value.command == "zsk switch"

    keys = [key for key in store.list_keys("example.com") if key.role == "zsk" and key.removed is None]
    new = max(keys, key=lambda key: (key.created, key.id))
    old = min(keys, key=lambda key: (key.created, key.id))
    assert new.published == started
    assert new.activated is None
    assert new.retired is None
    assert old.activated is not None
    assert old.retired is None

    # Moving the published timestamp, not a step counter, is what makes the step safe.
    connection = sqlite3.connect(store.path)
    connection.execute("UPDATE keys SET published = ? WHERE id = ?", (started - 10_000, new.id))
    connection.commit()
    connection.close()
    status = store.zone_status("example.com")
    assert status.zsk.ready(clock.t) is True

    store.zsk_switch("example.com")
    switched = clock.t
    status = store.zone_status("example.com")
    assert status.zsk.phase == "switched"
    assert status.zsk.next_command == "zsk finish"
    assert status.zsk.earliest == switched + 7200

    with pytest.raises(TooEarly):
        store.zsk_finish("example.com")
    store.zsk_finish("example.com", force=True)
    status = store.zone_status("example.com")
    assert status.zsk.phase == "steady"
    live = [key for key in store.list_keys("example.com") if key.role == "zsk" and key.removed is None]
    assert len(live) == 1
    assert live[0].id == new.id
    removed = [key for key in store.list_keys("example.com") if key.role == "zsk" and key.removed is not None]
    assert removed[0].retired == switched
    assert removed[0].removed == switched


def test_zsk_switch_on_time_without_force(store, clock):
    serveable(store)
    store.zsk_start("example.com")
    clock.advance(300)
    store.zsk_switch("example.com")
    clock.advance(7200)
    store.zsk_finish("example.com")
    assert store.zone_status("example.com").zsk.phase == "steady"


def test_cannot_skip_or_overlap_zsk_steps(store):
    serveable(store)
    with pytest.raises(ItyError):
        store.zsk_switch("example.com")
    store.zsk_start("example.com")
    with pytest.raises(ItyError):
        store.zsk_start("example.com")
    with pytest.raises(ItyError):
        store.zsk_finish("example.com")


def test_ksk_double_signature_uses_timestamps(store, clock):
    serveable(store)
    started = clock.t
    store.ksk_start("example.com")
    status = store.zone_status("example.com")
    assert status.ksk.phase == "double-sign"
    assert status.ksk.next_command == "ksk ds-submitted"
    assert status.ksk.earliest == started + 300
    signing = [key for key in store.list_keys("example.com") if key.role == "ksk" and key.active]
    assert len(signing) == 2

    with pytest.raises(TooEarly):
        store.ksk_ds_submitted("example.com")
    clock.advance(300)
    store.ksk_ds_submitted("example.com")
    submitted = clock.t
    status = store.zone_status("example.com")
    assert status.ksk.phase == "ds-submitted"
    assert status.ksk.earliest == submitted + 3600
    with pytest.raises(TooEarly):
        store.ksk_finish("example.com")
    clock.advance(3600)
    store.ksk_finish("example.com")
    assert store.zone_status("example.com").ksk.phase == "steady"
    live = [key for key in store.list_keys("example.com") if key.role == "ksk" and key.removed is None]
    assert len(live) == 1
    assert live[0].created == started


def test_force_bypasses_the_wait_only(store):
    serveable(store)
    with pytest.raises(ItyError):
        store.ksk_ds_submitted("example.com", force=True)
    store.ksk_start("example.com")
    store.ksk_ds_submitted("example.com", force=True)
    assert store.zone_status("example.com").ksk.phase == "ds-submitted"


def test_config_hides_inactive_signing_and_removed_keys(store):
    serveable(store)
    _generation, _updated, document = store.snapshot("203.0.113.10")
    zone = document["zones"][0]
    assert zone["rrsig_validity"] == 7200
    assert zone["ttl_cap"] == 300
    roles = {key["role"]: key for key in zone["keys"]}
    assert roles["ksk"]["active"] is True
    assert roles["zsk"]["active"] is True
    assert "private" in roles["zsk"]

    store.zsk_start("example.com")
    _generation, _updated, document = store.snapshot("203.0.113.10")
    zsks = [key for key in document["zones"][0]["keys"] if key["role"] == "zsk"]
    assert len(zsks) == 2
    assert sum(key["active"] for key in zsks) == 1
    assert all(key["private"] for key in zsks)

    store.zsk_switch("example.com", force=True)
    store.zsk_finish("example.com", force=True)
    _generation, _updated, document = store.snapshot("203.0.113.10")
    zsks = [key for key in document["zones"][0]["keys"] if key["role"] == "zsk"]
    assert len(zsks) == 1
    assert zsks[0]["active"] is True
    assert zsks[0]["removed"] is None
