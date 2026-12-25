"""Static missing-field refusal for tools/cfoptions_groups_115.py.

The refusal used to read type(obj).__name__, a metaclass
attribute lookup: a hostile metaclass __name__ could raise
while formatting the refusal and replace the ValueError with
its own exception, and any lookup side effect ran on the
refusal path itself.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from cfoptions_groups_115 import (  # noqa: E402
    GroupVector, OptionGroup, build_cfoptions_configurable)


class _HostileMeta(type):
    calls = 0

    @property
    def __name__(cls):
        type(cls).calls += 1
        raise RuntimeError("name boom")


class _EvilGroup(OptionGroup, metaclass=_HostileMeta):
    pass


class _EvilVector(GroupVector, metaclass=_HostileMeta):
    pass


def test_deleted_field_refuses_statically():
    group = _EvilGroup("MutableCFOptions", 0x20, 0x6506B20, 62)
    del group.name
    _HostileMeta.calls = 0
    try:
        group.heap_backed
    except ValueError:
        pass
    else:
        raise AssertionError("deleted name did not raise")
    assert _HostileMeta.calls == 0

    vec = _EvilVector()
    del vec.groups
    _HostileMeta.calls = 0
    try:
        vec.size
    except ValueError:
        pass
    else:
        raise AssertionError("deleted groups did not raise")
    assert _HostileMeta.calls == 0


def test_well_formed_groups_unchanged():
    vec = build_cfoptions_configurable()
    assert vec.size == 2
    assert [g.name for g in vec.groups] == [
        "MutableCFOptions", "ImmutableCFOptions"]
    assert all(g.heap_backed for g in vec.groups)
