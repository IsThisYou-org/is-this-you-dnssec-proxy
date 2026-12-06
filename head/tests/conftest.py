import time

import pytest

from ity.store import Store


class Clock:

    def __init__(self, start: int | None = None):
        self.t = int(time.time()) if start is None else start

    def __call__(self) -> float:
        return float(self.t)

    def advance(self, seconds: int) -> None:
        self.t += seconds


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    return Store(str(tmp_path / "ity.sqlite"), now=clock)


def serveable(store: Store) -> None:
    store.add_proxy("203.0.113.10", "token-one")
    store.add_zone("example.com")
    store.add_proxy_upstream("203.0.113.10", "192.0.2.1")
    store.generate_keys("example.com")
