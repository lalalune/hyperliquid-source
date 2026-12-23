"""Static missing-field refusal for tools/dboptions_groups_115.py.

The refusal used to format type(obj).__name__, a metaclass
attribute lookup: a hostile metaclass __name__ could raise
while formatting the refusal and replace the ValueError with
its own exception (or run side effects on the refusal path).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from dboptions_groups_115 import (  # noqa: E402
    GroupVector,
    OptionGroup,
    build_dboptions_configurable,
)


class _HostileMeta(type):
    calls = 0

    @property
    def __name__(cls):
        type(cls).calls += 1
        raise RuntimeError("name boom")


class _HostileGroup(OptionGroup, metaclass=_HostileMeta):
    pass


class _HostileVector(GroupVector, metaclass=_HostileMeta):
    pass


def test_missing_field_refusal_is_static():
    group = _HostileGroup("MutableDBOptions", 0x20, 0x6506DC0, 19)
    del group.name
    _HostileMeta.calls = 0
    try:
        group.heap_backed
    except ValueError:
        pass
    else:
        raise AssertionError("deleted name accepted by heap_backed")
    assert _HostileMeta.calls == 0

    vec = _HostileVector()
    vec.register("a", 0x20, 0x1000, 1)
    del vec.groups
    _HostileMeta.calls = 0
    try:
        vec.size
    except ValueError:
        pass
    else:
        raise AssertionError("deleted groups accepted by size")
    assert _HostileMeta.calls == 0


def test_well_formed_groups_unchanged():
    vec = build_dboptions_configurable()
    assert vec.size == 2 and vec.capacity == 2
    assert all(g.heap_backed for g in vec.groups)
